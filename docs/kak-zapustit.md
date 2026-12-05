# Как это запустить: пошагово, с нуля

Эта инструкция — для случая «хочу сам убедиться, что схема работает».
Она длиннее, чем нужно в бою, потому что на каждом шаге есть проверка: если
что-то не так, вы узнаёте об этом сразу, а не через полчаса на шаге 7.

Порядок один и тот же: **сервер → сборка → первый запуск → одобрение →
второй запуск**. Сначала всё на одной машине (так проще поймать ошибку),
потом то же самое, но сервер в интернете.

Если что-то пошло не так — в конце есть таблица «симптом → причина».

> **Если вы на Windows — сразу прочтите это.** В инструкции почти везде
> команды для Linux. На Windows три отличия, и первое ломает сборку сразу:
>
> | Linux | Windows |
> |---|---|
> | `make native-force` | `native\build-windows.bat` |
> | `--native-lib native/libox.so` | `--native-lib native/ox.dll` |
> | `--native-cc "make native-force"` | `--native-cc native\build-windows.bat` |
>
> `make` в Windows падает на `rm -f` ещё до компилятора
> (`CreateProcess(NULL, rm -f ...) failed`, `Ошибка 2`) — это не поломка
> вашего дерева, а отсутствие `rm`. Вместо `make` везде используйте
> `native\build-windows.bat`, а для сборки артефакта — `build-win.bat`
> (он делает всё сам, см. шаг 6).

---

## Часть 1. Попробовать на одной машине (15 минут)

Здесь нет Docker и нет интернета: сервер и «клиент» на одном компьютере.
Цель — увидеть своими глазами заявку и одобрение.

### Что нужно

- **LuaJIT** с заголовками (в репозитории он собирается за минуту, см. ниже).
- **Python 3.10+** — только для сервера, без библиотек.
- **Компилятор C** — `cc`/`gcc` на Linux/macOS, Visual Studio или MinGW на
  Windows. Он нужен, чтобы собрать `libox.so` / `ox.dll`.
- **curl** — есть на Linux и macOS, в Windows 10+ тоже есть.

### Шаг 1. Взять репозиторий

```sh
git clone https://github.com/banan2114/lua-protect.git
cd lua-protect
```

### Шаг 2. Проверить, что LuaJIT есть

```sh
luajit -v
```

Ожидаемо: `LuaJIT 2.1.…`. Если команды нет — соберите или скачайте:

- **Linux/macOS:** `git clone https://github.com/LuaJIT/LuaJIT.git /tmp/lj`,
  `cd /tmp/lj && make`, затем добавьте `/tmp/lj/src` в `PATH`.
- **Windows:** скачайте сборку LuaJIT с luajit.org, распакуйте, добавьте
  папку в `PATH`.

### Шаг 3. Создать секрет

```sh
luajit tools/native.lua gen native/secret.key
```

Ожидаемо: `native: wrote native/secret.key (32 bytes)`.

Это **один и тот же** ключ для сборки и для сервера. Он связывает их:
сервер на нём подписывает лиз (разрешение), сборка им же проверяет.

Если запустить ещё раз, команда откажется:

```
native: native/secret.key already exists; pass --force to rotate it
```

Так и надо: `--force` перевыпустит ключ и все старые сборки перестанут
работать. Без нужды его не трогайте.

### Шаг 4. Собрать нативный модуль

**На Linux/macOS:**

```sh
make native-force
```

**На Windows — не `make`.** Там другой модуль (`ox.dll`) и другой скрипт:

```bat
native\build-windows.bat
```

Это важно: `make` в Windows обычно ставится вместе с MinGW, но `rm` в нём
нет, и `make native-force` падает ещё до компилятора:

```
process_begin: CreateProcess(NULL, rm -f native/libox.so, ...) failed.
make (e=2): Не удается найти указанный файл.
make: *** [native-force] Ошибка 2
```

Модуль после такого сообщения **не собран**, и дальше идти нельзя. В свежей
версии `Makefile` это уже не падает (на Windows он использует `del`), но
собирать Windows-модуль всё равно надо `native\build-windows.bat`: только он
знает про `cl.exe`/`gcc`, `advapi32.lib` и расширение `.dll`.

Ожидаемо на Linux: строка с `cc -O3 … -o native/libox.so native/ox.c`.
Ожидаемо на Windows: `built native\ox.dll with MSVC` (или `with MinGW`).

Зачем `native-force`, а не `native`: обычный `make native` смотрит на время
изменения файлов. Если сборка и модуль сделаны в одну секунду (а на быстрой
машине это норма), `make` скажет «Nothing to be done» и оставит модуль
**без** активации. Артефакт тогда соберётся, но гейта внутри не будет.
`native-force` пересобирает всегда — это на секунду дольше и снимает вопрос.
`native\build-windows.bat` пересобирает DLL всегда по той же причине.

Проверка, что гейт на месте — **Linux/macOS**:

```sh
luajit -e 'local f=require("ffi") f.cdef[[int ox_require_activation(void);]] print("gate:", f.load("native/libox.so").ox_require_activation())'
```

**Windows:**

```bat
luajit -e "local f=require('ffi') f.cdef[[int ox_require_activation(void);]] print('gate:', f.load('native/ox.dll').ox_require_activation())"
```

Ожидаемо: `gate: 0` — сейчас ещё ноль, потому что флаг активации появится
только на шаге 6. Это нормально; вернёмся к этой проверке.

### Шаг 5. Запустить сервер (без Docker, на loopback)

Откройте **второй терминал** и выполните (из папки репозитория):

```sh
ACTIVATION_SECRET=native/secret.key \
ACTIVATION_HOST=127.0.0.1 \
ACTIVATION_PORT=8080 \
ACTIVATION_DAYS=1 \
ACTIVATION_APPROVE=approve \
ACTIVATION_ADMIN=1 \
ACTIVATION_ADMIN_TOKEN=local-test-token-123456 \
ACTIVATION_ADMIN_HOST=127.0.0.1 \
ACTIVATION_ADMIN_PORT=8081 \
ACTIVATION_STORE=store.json \
python3 server/activate_server.py
```

Ожидаемо в выводе:

```
activate: admin API on http://127.0.0.1:8081 (loopback + token only)
activate: listening on 127.0.0.1:8080, leases 1.0 day(s), no machine limit, approval required
```

Проверка в третьем терминале (или в этом же, если умеете в фон):

```sh
curl -s http://127.0.0.1:8080/health     # ok
```

Три вещи, которые здесь важны:

- `ACTIVATION_HOST=127.0.0.1` — сервер слушает только свой компьютер.
  Для реального сервера это будет `0.0.0.0`, но тогда обязателен TLS
  (часть 2).
- `ACTIVATION_ADMIN=1` + токен — включает админку. Без токена сервер
  откажется стартовать: это защита от «включил админку и забыл пароль».
- `ACTIVATION_APPROVE=approve` — каждый новый компьютер попадает в очередь
  заявок, пока вы его не одобрите.

### Шаг 6. Собрать артефакт

Вернитесь в **первый** терминал (там, где репозиторий).

**Linux/macOS:**

```sh
mkdir -p out
luajit tools/luaprotect.lua examples/protected-app/app.lua \
    -o out/app.lua \
    --preset max \
    --native-lib native/libox.so \
    --native-secret native/secret.key \
    --native-embed --native-loader --native-guard \
    --activate-url http://127.0.0.1:8080/activate \
    --activate-transport curl \
    --activate-offline 2 \
    --native-cc "make native-force"
```

**Windows** — одной командой, без ручного набора флагов:

```bat
set ACTIVATION_URL=http://127.0.0.1:8080/activate
set ACTIVATION_OFFLINE=2
build-win.bat examples\protected-app\app.lua out\app.win.lua
```

`build-win.bat` сам подставит `--native-lib native/ox.dll`,
`--native-cc native\build-windows.bat`, `--native-secret native/secret.key`,
`--activate-transport curl` и `--activate-grace 0`, и сам создаст `out`.
Если хочется вручную — замените в блоке выше `native/libox.so` на
`native/ox.dll`, а `--native-cc "make native-force"` на
`--native-cc native\build-windows.bat`.

Ожидаемо: несколько строк `luaprotect: …` и `out/app.lua` примерно на
120 КБ.

Что тут обязательно и почему:

| флаг | зачем |
|---|---|
| `--native-embed` | модуль внутри артефакта: получателю не надо носить `.so`/`.dll` рядом |
| `--native-secret native/secret.key` | **явно** тот же ключ, что у сервера. Без него `max` сделает новый ключ на каждую сборку, и сервер не сможет её обслужить |
| `--native-cc "make native-force"` (Linux) / `native\build-windows.bat` (Windows) | пересобрать модуль с гейтом; без пересборки активации не будет вовсе |
| `--activate-url http://127.0.0.1:8080/activate` | сюда артефакт ходит за разрешением. `http://` разрешён **только** для `127.0.0.1`; для любого другого хоста — только `https://` |
| `--activate-transport curl` | по умолчанию артефакт ждёт, что программа сама предоставит функцию `_G.__lp_activate`. Без неё он молча уйдёт в кэш. `curl` — чтобы «просто запустилось» |
| `--activate-offline 2` | сколько раз артефакт может стартовать из кэша, когда сервер сказал «нет». Это и есть механизм отзыва (см. часть 3) |
| `--activate-sign-key` | **необязательно.** Если сервер собран с ключом подписи, флаг нужен на обеих сторонах. Для первого прогона без него проще |

Проверка, что гейт теперь есть — **Linux/macOS**:

```sh
luajit -e 'local f=require("ffi") f.cdef[[int ox_require_activation(void); int ox_offline_limit(void);]] local l=f.load("native/libox.so") print("gate:", l.ox_require_activation(), "offline:", l.ox_offline_limit())'
```

**Windows:**

```bat
luajit -e "local f=require('ffi') f.cdef[[int ox_require_activation(void); int ox_offline_limit(void);]] local l=f.load('native/ox.dll') print('gate:', l.ox_require_activation(), 'offline:', l.ox_offline_limit())"
```

Ожидаемо: `gate: 1 offline: 2`. Если `gate: 0` — модуль не пересобрался,
и артефакт получился без защиты. Вернитесь к шагу 4 и проверьте, что в
`--native-cc` именно `make native-force`.

### Шаг 7. Первый запуск — это заявка

```sh
luajit out/app.lua
```

Ожидаемо:

```
luajit: Xy9kQ2mNpA:1: damaged payload
```

**Это не ошибка сборки.** Так выглядит «программа попросила доступ и ждёт».
Сервер записал ваш компьютер в очередь, а разрешения ещё нет, поэтому
артефакт не выдал ключ и упал на первом же байте.

Проверьте лог сервера (во втором терминале): там должна появиться строка
`POST /activate`. Если её нет — запрос не ушёл, смотрите таблицу в конце.

### Шаг 8. Посмотреть очередь и одобрить

```sh
luajit tools/activate.lua admin --token local-test-token-123456 status
```

Ожидаемо:

```
approval mode: true
machines: 0, pending: ["39cf774cc05710547a3dca050f6bff96"], approved: 0, denied: 0
signing: false, revoked builds: []
waiting: "39cf774cc05710547a3dca050f6bff96"
```

`waiting:` — это и есть ваш компьютер (точнее, его `hwid`). Одобрите его:

```sh
luajit tools/activate.lua admin --token local-test-token-123456 \
    approve --hwid 39cf774cc05710547a3dca050f6bff96
```

Ожидаемо: `{"approved": "39cf774cc05710547a3dca050f6bff96"}`.

Вместо `approve` можно `deny --hwid …` — тогда этот компьютер не получит
доступ никогда, даже после повторных запусков.

### Шаг 9. Второй запуск — работает

```sh
luajit out/app.lua
```

Ожидаемо:

```
== lua-protect demo app ==
engine: Lua 5.1
tier    : alpha
…
```

Всё. Ровно этот цикл и будет в бою: человек запускает, вы одобряете, он
запускает снова.

### Шаг 10. Проверить отзыв (важно понять механику)

Одобренный артефакт положил разрешение (лиз) в файл в домашней папке,
примерно `~/.lua-protect-<отпечаток>.lease`. Поэтому:

```sh
# отзываем сборку: нужен её отпечаток
FP=$(grep -o 'OX_BUILD_FP {[^}]*}' native/ox_build.inc | grep -o '0x[0-9a-f]*' | sed 's/0x//' | tr -d '\n')
echo "$FP"
luajit tools/activate.lua admin --token local-test-token-123456 revoke --fp "$FP"
```

Теперь запускайте `luajit out/app.lua` несколько раз подряд. С `--activate-offline 2`
будет так:

- запуск 1 — работает (кэш);
- запуск 2 — работает (кэш);
- запуск 3 — `damaged payload`, и дальше уже не запустится.

Это и есть **работающий отзыв**. Если собрать без `--activate-offline`,
отзыв не подействует, пока компьютер выходит в интернет: каждый запуск
получает свежий лиз. Это не баг, а цена офлайн-режима — подробности в
[`docs/activation.md`](activation.md), раздел «Отзыв».

Вернуть обратно:

```sh
luajit tools/activate.lua admin --token local-test-token-123456 unrevoke --fp "$FP"
```

---

## Часть 2. То же самое, но сервер в интернете

Отличия от части 1 ровно четыре: секрет на сервере, TLS, `https://` в
сборке и админка только по SSH.

### Шаг 1. Подготовить сервер

На сервере (Linux, root или sudo):

```sh
apt install -y docker.io docker-compose-plugin    # или ваш пакетный менеджер
git clone https://github.com/banan2114/lua-protect.git /opt/lua-protect
cd /opt/lua-protect
```

Скопируйте туда **тот же** `native/secret.key`, с которым будете собирать:

```sh
# на вашем компьютере
scp native/secret.key root@ВАШ_СЕРВЕР:/opt/lua-protect/server/secret.key
```

и задайте права — это не мелочь, на ней спотыкаются:

```sh
# на сервере
chown 10001:10001 /opt/lua-protect/server/secret.key
chmod 600 /opt/lua-protect/server/secret.key
```

Почему `10001`: внутри контейнера процесс работает не от root, а от
пользователя с этим номером. `chmod 600` без `chown` закрывает файл и для
него — контейнер уходит в бесконечный `Restarting` с `Permission denied`.

### Шаг 2. Настроить `.env`

```sh
cd /opt/lua-protect
cat > server/.env <<'EOF'
ACTIVATION_APPROVE=approve
ACTIVATION_ADMIN=1
ACTIVATION_ADMIN_TOKEN=ЗАМЕНИТЕ_МЕНЯ_НА_СЛУЧАЙНУЮ_СТРОКУ
ACTIVATION_BIND_PORT=8080
ACTIVATION_ADMIN_BIND_PORT=8081
EOF
chmod 600 server/.env
```

Токен — минимум 16 символов, придумайте случайный. Он даёт полный доступ
к админке, поэтому в чатах и в git ему не место.

### Шаг 3. Поставить TLS

Сборка отказывается ходить по `http://` на любой адрес, кроме
`127.0.0.1`. Значит, между интернетом и контейнером нужен nginx (или Caddy)
с сертификатом. Минимальный nginx:

```nginx
server {
    listen 443 ssl;
    server_name lic.example.com;

    ssl_certificate     /etc/letsencrypt/live/lic.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/lic.example.com/privkey.pem;

    location /activate {
        proxy_pass http://127.0.0.1:8080/activate;
        proxy_set_header Host $host;
    }
}
```

Сертификат проще всего получить через `certbot --nginx -d lic.example.com`.

Обратите внимание: наружу открыт только `/activate`. Админка (`8081`)
остаётся на `127.0.0.1` и из интернета недоступна вообще — это и есть
требование «только с локальной машины».

### Шаг 4. Запустить

```sh
cd /opt/lua-protect
docker compose -f server/docker-compose.yml up -d --build
docker compose -f server/docker-compose.yml ps        # ждём healthy
curl -s https://lic.example.com/health                # ok
```

Если `ps` показывает `Restarting` — почти всегда права на `secret.key`
(шаг 1). Посмотреть причину:

```sh
docker compose -f server/docker-compose.yml logs --tail=20
```

### Шаг 5. Собрать артефакт у себя

Те же флаги, что в части 1, меняются две строки:

```sh
--activate-url https://lic.example.com/activate
```

и, если вы включили подпись, добавляется `--activate-sign-key signer.key`.

Подпись — это дополнительный замок: без закрытого ключа никто, даже тот,
у кого есть `secret.key`, не сможет выписать себе лиз. Включается с двух
сторон:

```sh
# у вас, один раз: создаёт signer.key и печатает публичную половину
luajit tools/activate.lua keygen --out signer.key
```

```sh
# на сервере: положить signer.key рядом с secret.key и раскомментировать
# в server/docker-compose.yml две строки — ACTIVATION_SIGN_KEY и volume
scp signer.key root@ВАШ_СЕРВЕР:/opt/lua-protect/server/signer.key
```

и в сборке — `--activate-sign-key signer.key`.

**Правило:** ключ подписи должен быть либо с обеих сторон, либо ни с одной.
Сборка с ключом отвергает неподписанный лиз («damaged payload»), сервер без
ключа выдаёт неподписанный.

### Шаг 6. Проверять — по SSH

Админка живёт только на сервере, поэтому команды `admin` выполняются там:

```sh
ssh root@ВАШ_СЕРВЕР
cd /opt/lua-protect
export ACTIVATION_ADMIN_TOKEN='тот же токен, что в .env'
luajit tools/activate.lua admin status
luajit tools/activate.lua admin approve --hwid …
```

Если `luajit` на сервере нет, а тратить время не хочется — пробросьте порт
на свою машину:

```sh
# у вас: пока команда запущена, 127.0.0.1:8081 — это админка сервера
ssh -N -L 8081:127.0.0.1:8081 root@ВАШ_СЕРВЕР
```

Порт при этом всё равно не выходит в интернет: туннель идёт внутри SSH.

Дальше — как в части 1: первый запуск у человека даёт заявку, вы одобряете,
второй запуск работает.

---

## Часть 3. Windows: собрать `app.win.lua`

Здесь есть одна тонкость, которой нет на Linux: у Windows-сборки свой
модуль (`ox.dll`), и он должен быть собран **той же** командой, что
прописана в `--native-cc`.

### Шаг 1. Компилятор

Нужен один из двух:

- **Visual Studio** — установите «Desktop development with C++», затем
  откройте **«x64 Native Tools Command Prompt for VS»** (не обычный cmd:
  там нет `cl.exe` в `PATH`).
- **MinGW-w64** — например, через `winget install BrechtSanders.WinLibs.POSIX.UCRT`.

### Шаг 2. LuaJIT и curl

- LuaJIT: скачайте с luajit.org, распакуйте, добавьте папку в `PATH`.
  Проверка: `luajit -v`.
- curl: в Windows 10/11 он уже есть. Проверка: `curl --version`.

### Шаг 3. Секрет

```bat
cd C:\путь\к\lua-protect
luajit tools\native.lua gen native\secret.key
```

Это **тот же файл**, который лежит на сервере. Если сервер уже настроен —
не генерируйте новый, а скопируйте старый с сервера.

### Шаг 4. Сборка одной командой

```bat
set ACTIVATION_URL=https://lic.example.com/activate
set ACTIVATION_OFFLINE=2
set ACTIVATION_SIGN_KEY=signer.key
build-win.bat examples\protected-app\app.lua out\app.win.lua
```

`build-win.bat` сам:

- соберёт `native\ox.dll` (всегда заново — так задумано, иначе можно
  поймать старый модуль с другим ABI);
- добавит `--native-cc native\build-windows.bat`, `--activate-transport curl`,
  `--activate-url`, `--activate-offline`, `--activate-grace 0`;
- возьмёт секрет из `native\secret.key`;
- не станет запускать артефакт в конце: при активации первый запуск — это
  заявка, и «damaged payload» в консоли сборщика выглядело бы как поломка.

Без `ACTIVATION_URL` тот же батник собирает обычную сборку без активации —
поведение не изменилось.

### Шаг 5. Проверка на своей машине

```bat
set ACTIVATION_ADMIN_TOKEN=локальный токен
luajit out\app.win.lua
```

Первый запуск — `damaged payload`, дальше одобрение (часть 1, шаг 8) и
второй запуск.

### Что отдавать человеку

Два файла:

1. `out\app.win.lua` — сама программа, один файл;
2. LuaJIT для Windows — ссылку на luajit.org.

`ox.dll` рядом не нужен: при `--native-embed` он внутри артефакта.
Скажите человеку запускать так:

```bat
luajit app.win.lua
```

---

## Часть 4. Если что-то не так

Сначала посмотрите на **две вещи**: лог сервера и код возврата.

### Таблица «симптом → причина»

| что видите | что это значит | что делать |
|---|---|---|
| `CreateProcess(NULL, rm -f …) failed` / `make (e=2)` / `Ошибка 2` | вы на Windows, а `make` здесь без `rm` | `native\build-windows.bat` вместо `make`. В свежем `Makefile` это уже не падает, но DLL всё равно собирает батник |
| `damaged payload` при первом запуске | заявка ещё не одобрена. Это норма | `admin status`, `admin approve` |
| `damaged payload`, а в логе сервера **нет** `POST /activate` | запрос не ушёл | проверьте `--activate-transport curl`, наличие `curl`, правильный `--activate-url` |
| сервер отвечает **200**, а артефакт всё равно `damaged payload` | ключи не сходятся: `secret.key` в сборке ≠ на сервере, либо подпись включена с одной стороны | сверьте `md5sum`/`fc /b` файлов, проверьте `admin status` → `signing:` |
| `activate: native/ox_build.inc changed … pass --native-cc` | собираете с активацией, но без пересборки модуля | добавьте `--native-cc "make native-force"` |
| `activate: \`make native\` did not produce a module that requires activation` | `make` счёл модуль свежим и не пересобрал | замените на `make native-force` |
| `native module: … was built with key 0x…, this build uses 0x…` | модуль собран с одним секретом, а сборка берёт другой | `luajit tools/native.lua header native/secret.key native/ox_secret.h && make native-force` |
| `luaprotect: out/app.lua: No such file or directory` | нет каталога `out` | `mkdir -p out` |
| контейнер `Restarting`, в логах `Permission denied` | `chmod 600` без `chown 10001` | `chown 10001:10001 server/secret.key` |
| `admin`: `no JSON answer …` / `no answer from …` | админка не запущена или порт не тот | проверьте `ACTIVATION_ADMIN=1`, токен, `--url` |
| `admin`: `bad or missing token` | токен не тот | тот же токен, что в `.env` |
| отзыв не действует | сборка без `--activate-offline` | пересоберите с `--activate-offline 2` |

### Как понять, что именно вернул модуль

Если сервер отвечает 200, а артефакт отказывает, точный код скажет, в чём
дело. Сохраните это как `probe.lua` рядом с артефактом и запустите:

```lua
package.path = "./?.lua;" .. package.path
local ffi = require("ffi")
ffi.cdef[[
int ox_activation_nonce(unsigned char *out);
int ox_hwid(unsigned char *out);
int ox_activate(const unsigned char *lease, unsigned int n, unsigned int now,
                const unsigned char *nonce, unsigned int *expiry);
]]
local lib = ffi.load("native/libox.so")      -- на Windows: "native/ox.dll"
local nonce, hwid = ffi.new("uint8_t[8]"), ffi.new("uint8_t[16]")
lib.ox_activation_nonce(nonce)
lib.ox_hwid(hwid)
local function hex(s, n)
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%02x", s[i]) end
    return table.concat(t)
end
local body = ("LPACT1 hwid=%s fp=%s nonce=%s tag=%s now=%d"):format(
    hex(hwid, 16), "aaaaaaaaaaaaaaaa", hex(nonce, 8), "bbbbbbbbbbbbbbbb", os.time())
local f = io.open("body.txt", "wb"); f:write(body); f:close()
local p = io.popen("curl -sS -m 10 --data-binary @body.txt http://127.0.0.1:8080/activate")
local reply = p:read("*a"); p:close()
print("reply:", reply:sub(1, 60))
local h = reply:match("lease=(%x+)")
if not h then os.exit(1) end
local lease = (h:gsub("%x%x", function(c) return string.char(tonumber(c, 16)) end))
print("ox_activate rc =", lib.ox_activate(lease, #lease, os.time(), nonce, ffi.new("uint32_t[1]")))
```

Расшифровка кода:

| rc | что значит |
|---|---|
| `0` | лиз принят — проблема в другом месте |
| `-2` | неверная длина: сборка ждёт подписанный лиз (140 байт), а сервер выдал короткий (76). Включите подпись с обеих сторон |
| `-4` | **неверный MAC** — `secret.key` в сборке и на сервере разные. Это самая частая причина «200, но не работает» |
| `-5` | лиз выписан на другую сборку (`fp`) |
| `-6` | лиз выписан на другой компьютер (`hwid`) |
| `-8` | истёк срок |
| `-11` | неверная подпись: `signer.key` на сервере не тот, чей публичный ключ вшит в сборку |

---

## Итоговая шпаргалка

```sh
# 1. один раз
luajit tools/native.lua gen native/secret.key

# 2. сервер (Linux, Docker)
scp native/secret.key root@сервер:/opt/lua-protect/server/secret.key
ssh root@сервер 'chown 10001:10001 /opt/lua-protect/server/secret.key'
docker compose -f server/docker-compose.yml up -d --build

# 3. сборка
mkdir -p out
luajit tools/luaprotect.lua мой_скрипт.lua -o out/app.lua \
    --preset max --native-lib native/libox.so \
    --native-secret native/secret.key \
    --native-embed --native-loader --native-guard \
    --activate-url https://lic.example.com/activate \
    --activate-transport curl --activate-offline 2 \
    --native-cc "make native-force"

# 4. человек запускает → заявка
# 5. на сервере
luajit tools/activate.lua admin status
luajit tools/activate.lua admin approve --hwid <из status>
# 6. человек запускает снова → работает
```
