#!/bin/sh
# Interactive one-command setup of the activation backend on a Linux box:
# asks a few questions, then does the rest -- keys and config through
# tools/server.lua, a systemd unit, Caddy with a TLS certificate in front
# (it really wants its own certs in /var/lib/caddy) -- and verifies the
# result end to end. Run it as root:
#
#   sudo sh server/setup.sh
#
# The manual way (tools/server.lua init/doctor/run by hand, your own
# nginx/Caddy) keeps working exactly as before; this is only a launcher
# over the same pieces. Re-running is safe: existing config is patched,
# an existing Caddy site for the backend is left alone.
#
# Overrides for odd environments (containers, chroots): SETUP_ETC=/etc is
# where the Caddyfile and the unit go; SETUP_ASSUME_ROOT=1 skips the root
# check. LUAJIT/HOST integers are not read from the environment on purpose:
# the answers are the point of the script.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
ETC=${SETUP_ETC:-/etc}
DATA="$ROOT/server-data"

say() { printf '%s\n' "$*"; }
die() { say "ОШИБКА: $*"; exit 1; }

# ask VAR "Подсказка" "значение по умолчанию"
ask() {
    printf '%s [%s]: ' "$2" "$3"
    read -r "$1" || true
    eval "$1=\${$1:-\$3}"
}

num_ok() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac }

port_busy() {
    command -v ss >/dev/null 2>&1 || return 1
    ss -tln 2>/dev/null | grep -Eq ":$1[[:space:]]"
}

set_env() { # set_env FILE KEY VALUE
    if grep -q "^$2=" "$1" 2>/dev/null; then
        sed -i.bak "s|^$2=.*|$2=$3|" "$1" && rm -f "$1.bak"
    else
        printf '%s=%s\n' "$2" "$3" >> "$1"
    fi
}

wait_url() { # wait_url URL SECONDS -- health-check with a bounded wait, never forever
    _t=0
    while [ "$_t" -lt "$2" ]; do
        curl -fsS --max-time 2 "$1" >/dev/null 2>&1 && return 0
        sleep 2
        _t=$((_t + 2))
    done
    return 1
}

say "== Настройка сервера активации lua-protect =="
if [ "$(id -u)" != "0" ] && [ -z "${SETUP_ASSUME_ROOT:-}" ]; then
    die "нужен root (или sudo): ставь пакеты, пишу в /etc и в systemd. Запуск: sudo sh server/setup.sh"
fi

# ---------------------------------------------------------- prerequisites
command -v python3 >/dev/null 2>&1 \
    || die "нет python3. Поставь: apt install python3 (нужен 3.10+)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || die "python3 старше 3.10 -- серверу нужен минимум 3.10"

LUAJIT=${LUAJIT:-$(command -v luajit || true)}
if [ -z "$LUAJIT" ] && command -v apt-get >/dev/null 2>&1; then
    say "Нет luajit -- ставлю через apt (нужен tools/server.lua)..."
    apt-get update -qq && apt-get install -y -qq luajit >/dev/null
    LUAJIT=$(command -v luajit || true)
fi
[ -n "$LUAJIT" ] || die "нет luajit и не смог поставить. Вручную: apt install luajit"

# ---------------------------------------------------------------- prompts
say ""
say "Отвечай на вопросы (Enter = значение по умолчанию)."
ask HOST "Домен или IP этого сервера" ""
if [ -z "$HOST" ]; then
    HOST=$(curl -fsS --max-time 3 https://ifconfig.me 2>/dev/null || true)
    [ -n "$HOST" ] || HOST=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ -n "$HOST" ] || die "не смог определить IP сервера -- укажи домен/IP вручную"
    say "Определил адрес сервера: $HOST"
fi

HTTPS_PORT=9443
tries=0
while port_busy "$HTTPS_PORT"; do
    say "Порт $HTTPS_PORT уже занят (Xray и панель 3x-ui на 443/8443 не трогаем -- выбери другой)."
    ask HTTPS_PORT "HTTPS-порт Caddy (снаружи)" "9443"
    num_ok "$HTTPS_PORT" || die "порт должен быть числом: $HTTPS_PORT"
    tries=$((tries + 1))
    [ "$tries" -lt 5 ] || die "все предложенные порты заняты -- освободи один и запусти скрипт снова"
done

BACKEND_PORT=18080
tries=0
while port_busy "$BACKEND_PORT"; do
    if curl -fsS --max-time 2 "http://127.0.0.1:$BACKEND_PORT/health" >/dev/null 2>&1; then
        say "На порту $BACKEND_PORT уже отвечает сервер активации -- оставляем его."
        break
    fi
    say "Порт $BACKEND_PORT занят чем-то другим."
    ask BACKEND_PORT "Внутренний порт сервера (127.0.0.1)" "18080"
    num_ok "$BACKEND_PORT" || die "порт должен быть числом: $BACKEND_PORT"
    tries=$((tries + 1))
    [ "$tries" -lt 5 ] || die "все предложенные порты заняты -- освободи один и запусти скрипт снова"
done

ask DAYS "Срок жизни лизы, дней" "30"
num_ok "$DAYS" || die "срок должен быть числом: $DAYS"
ask APPROVE_ANS "Новые машины одобрять вручную (approve)? y/N" "n"
case "$APPROVE_ANS" in y|Y|yes|YES) APPROVE=approve ;; *) APPROVE=open ;; esac

say ""
say "Будет так: https://$HOST:$HTTPS_PORT/activate -> Caddy -> 127.0.0.1:$BACKEND_PORT, лиза на $DAYS дней, approve=$APPROVE"

# ------------------------------------------------------- keys and config
mkdir -p "$DATA"
FIRST_SECRET=0
[ -f "$DATA/secret.key" ] || FIRST_SECRET=1
if [ ! -f "$DATA/config.env" ]; then
    say "Создаю server-data/ (ключи и config.env)..."
    if [ "$APPROVE" = "approve" ]; then
        "$LUAJIT" tools/server.lua init --dir server-data --port "$BACKEND_PORT" --days "$DAYS" --approve >/dev/null
    else
        "$LUAJIT" tools/server.lua init --dir server-data --port "$BACKEND_PORT" --days "$DAYS" >/dev/null
    fi
else
    say "config.env уже есть -- обновляю только порты, срок и approve."
fi
set_env "$DATA/config.env" ACTIVATION_HOST 127.0.0.1
set_env "$DATA/config.env" ACTIVATION_PORT "$BACKEND_PORT"
set_env "$DATA/config.env" ACTIVATION_DAYS "$DAYS"
set_env "$DATA/config.env" ACTIVATION_APPROVE "$APPROVE"

say "Проверяю конфигурацию (doctor)..."
"$LUAJIT" tools/server.lua doctor --dir server-data \
    || say "doctor нашёл проблемы выше -- продолжаю, финальные health-проверки всё покажут."

# ------------------------------------------------------------------- Caddy
if ! command -v caddy >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 \
        || die "нет Caddy и нет apt-get. Поставь Caddy вручную: https://caddyserver.com/docs/install -- и запусти скрипт снова"
    say "Ставлю Caddy через apt-репозиторий..."
    install -d -m 0755 /usr/share/keyrings
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key \
        | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt \
        > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq && apt-get install -y caddy >/dev/null
fi

CADDYFILE="$ETC/caddy/Caddyfile"
mkdir -p "$ETC/caddy"
if grep -q "lua-protect activation" "$CADDYFILE" 2>/dev/null; then
    say "Сайт активации в Caddy уже прописан -- оставляю как есть."
else
    [ -f "$CADDYFILE" ] && cp "$CADDYFILE" "$CADDYFILE.bak.$(date +%s)"
    {
        printf '\n# lua-protect activation (added by server/setup.sh)\n'
        printf 'https://%s:%s {\n' "$HOST" "$HTTPS_PORT"
        printf '    reverse_proxy 127.0.0.1:%s\n' "$BACKEND_PORT"
        printf '}\n'
    } >> "$CADDYFILE"
    say "Добавил сайт в $CADDYFILE (старый файл сохранён рядом как .bak.*)."
fi

if command -v ufw >/dev/null 2>&1; then
    ufw allow "$HTTPS_PORT/tcp" >/dev/null 2>&1 || true
    ufw allow 80/tcp >/dev/null 2>&1 || true
    say "Файрвол: порты $HTTPS_PORT и 80 открыты (если ufw активен)."
fi

# ------------------------------------------------------------- activation
UNIT="$ETC/systemd/system/lua-protect-activate.service"
if [ ! -f "$UNIT" ]; then
    mkdir -p "$ETC/systemd/system"
    {
        printf '[Unit]\nDescription=lua-protect activation backend\nAfter=network-online.target\n\n'
        printf '[Service]\nType=simple\nWorkingDirectory=%s\n' "$ROOT"
        printf 'ExecStart=%s %s/tools/server.lua run --dir %s/server-data\n' "$LUAJIT" "$ROOT" "$ROOT"
        printf 'Restart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n'
    } > "$UNIT"
    say "Создал systemd-юнит lua-protect-activate."
else
    say "systemd-юнит уже есть -- не трогаю."
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now lua-protect-activate >/dev/null 2>&1 \
        || die "systemctl не смог стартовать lua-protect-activate: systemctl status lua-protect-activate"
    systemctl restart caddy >/dev/null 2>&1 \
        || die "Caddy не перезапустился: journalctl -u caddy -n 30 --no-pager"
else
    say "systemd нет -- запускаю без него (nohup). Для продакшна лучше юнит."
    nohup "$LUAJIT" tools/server.lua run --dir server-data > "$DATA/server.log" 2>&1 &
    nohup caddy run --config "$CADDYFILE" --adapter caddyfile > "$DATA/caddy.log" 2>&1 &
fi

say "Жду, пока поднимутся сервер и сертификат..."
wait_url "http://127.0.0.1:$BACKEND_PORT/health" 20 \
    || die "сервер не отвечает на 127.0.0.1:$BACKEND_PORT/health. Глянь: journalctl -u lua-protect-activate -n 30 --no-pager"
wait_url "https://$HOST:$HTTPS_PORT/health" 60 \
    || die "HTTPS на https://$HOST:$HTTPS_PORT/health не отвечает. Глянь: journalctl -u caddy -n 30 --no-pager (и открой порт $HTTPS_PORT и 80 в фаерволе провайдера)"

# ----------------------------------------------------------------- summary
say ""
say "================================================"
say "ГОТОВО. Адрес активации: https://$HOST:$HTTPS_PORT/activate"
if [ "$FIRST_SECRET" = "1" ]; then
    say ""
    say "ВНИМАНИЕ: только что создан НОВЫЙ server-data/secret.key."
    say "Если модуль собран на другой машине со своим секретом -- скопируй ТОТ"
    say "файл в server-data/secret.key и перезапусти сервис:"
    say "  systemctl restart lua-protect-activate"
fi
say ""
say "Сборка артефакта (из корня репозитория, на билд-машине):"
say "  luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \\"
say "      --native-lib native/ox.dll --native-secret server-data/secret.key \\"
say "      --native-cc \"sh native/build-windows.sh\" \\"
say "      --activate-url https://$HOST:$HTTPS_PORT/activate \\"
say "      --activate-sign-key server-data/signer.key ..."
say ""
say "Управление:"
say "  systemctl status lua-protect-activate   # состояние сервиса"
say "  journalctl -u lua-protect-activate -f   # живой лог сервера"
say "  luajit tools/server.lua status          # сводка по машинам и лизам"
