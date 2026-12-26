#!/bin/sh
# Stub harness for server/setup.sh and server/uninstall.sh.
#
#   sh tests/install-stubs.sh
#
# Linux and /bin/sh (dash) only, on purpose: the installer writes systemd
# units, ufw rules and /etc paths, so the rest of the suite's "runs everywhere"
# rule cannot apply. It is therefore NOT part of `make test`; CI runs it in the
# linux job only.
#
# Nothing real is touched: no root (SETUP_ASSUME_ROOT=1), no network, no
# systemd, no Caddy. Every external tool the scripts reach for -- ss, curl,
# systemctl, caddy, ufw, fuser, apt-get, pkill, id, useradd, chown, runuser --
# is a fake written into a temp PATH, the Lua entry point is answered by a
# luajit stub, all state lives in temp directories (SETUP_ETC, UNINSTALL_*),
# and the answers to the prompts come from a file on stdin. Each check prints
# one PASS/FAIL line; any failure makes the script exit non-zero.
set -u

TOP=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/lp-install-stubs.XXXXXX") || exit 1
BIN="$WORK/bin"
PASS=0
FAIL=0
RC=0
DIR=

cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT HUP INT TERM

ok() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$*"; }
header() { printf '\n== case %s ==\n' "$*"; }

# --------------------------------------------------------------- the fakes --
# Written once, used by every case. They read $LP_STATE, which each case sets
# to its own directory, so the "busy ports" list and the call logs are per
# case and nothing leaks between runs.
make_stubs() {
    mkdir -p "$BIN"

    cat > "$BIN/ss" <<'STUB'
#!/bin/sh
# Fake ss: listeners come from $LP_STATE/ss.conf ("PORT OWNER" per line).
p=0
for a in "$@"; do
    [ "$a" = "-tlnp" ] && p=1
done
printf 'State Recv-Q Send-Q Local-Address:Port Peer-Address:Port\n'
[ -f "$LP_STATE/ss.conf" ] || exit 0
while read -r port owner; do
    [ -n "${port:-}" ] || continue
    if [ "$p" = 1 ]; then
        printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:* users:(("%s",pid=4242,fd=3))\n' "$port" "$owner"
    else
        printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:*\n' "$port"
    fi
done < "$LP_STATE/ss.conf"
STUB

    cat > "$BIN/curl" <<'STUB'
#!/bin/sh
# Fake curl: every URL answers "ok" (the /health body), so the bounded waits
# return immediately instead of sleeping.
printf '%s\n' "$*" >> "$LP_STATE/curl.calls"
printf 'ok\n'
STUB

    cat > "$BIN/luajit" <<'STUB'
#!/bin/sh
# Fake luajit: logs, and turns `tools/server.lua init` into the key files the
# real init would write (the partial-setup check on a re-run reads them).
printf '%s\n' "$*" >> "$LP_STATE/luajit.calls"
case " $* " in
    *" init "*)
        mkdir -p server-data
        : > server-data/secret.key
        : > server-data/signer.key
        ;;
esac
exit 0
STUB

    cat > "$BIN/systemctl" <<'STUB'
#!/bin/sh
# Fake systemctl with just enough state to be honest about what setup.sh asks:
# `is-active` reads the flag the start/restart calls set (so a re-run sees the
# service it started itself), `cat` reports a unit only when its file is there,
# and stop/disable clears the flag again.
printf '%s\n' "$*" >> "$LP_STATE/tool.calls"
case "$*" in
    "is-active --quiet lua-protect-activate")
        [ -f "$LP_STATE/service.active" ] && exit 0
        exit 3 ;;
    "is-active --quiet caddy")
        [ -f "$LP_STATE/caddy.active" ] && exit 0
        exit 3 ;;
    "cat lua-protect-activate")
        [ -f "$LP_STATE/etc/systemd/system/lua-protect-activate.service" ] && exit 0
        exit 1 ;;
    "cat caddy")
        [ -f "$LP_STATE/etc/systemd/system/caddy.service" ] && exit 0
        exit 1 ;;
    "enable --now lua-protect-activate"|"start lua-protect-activate"|"restart lua-protect-activate")
        : > "$LP_STATE/service.active" ;;
    "disable --now lua-protect-activate"|"stop lua-protect-activate")
        rm -f "$LP_STATE/service.active" ;;
    "enable --now caddy"|"start caddy"|"restart caddy")
        : > "$LP_STATE/caddy.active" ;;
esac
exit 0
STUB

    cat > "$BIN/caddy" <<'STUB'
#!/bin/sh
# Fake caddy: accepts every Caddyfile unless the case planted
# $LP_STATE/caddy.validate.fail (which is how the restore path is driven).
# Every call is logged, so the harness can see that validation came before any
# restart.
printf '%s\n' "$*" >> "$LP_STATE/tool.calls"
printf '%s\n' "$*" >> "$LP_STATE/caddy.calls"
case "$*" in
    validate*)
        if [ -f "$LP_STATE/caddy.validate.fail" ]; then
            printf 'Error: adapting config using caddyfile: unrecognized directive: nonsense\n' >&2
            exit 1
        fi ;;
esac
exit 0
STUB

    cat > "$BIN/ufw" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$LP_STATE/ufw.calls"
exit 0
STUB

    cat > "$BIN/fuser" <<'STUB'
#!/bin/sh
printf 'fuser %s\n' "$*" >> "$LP_STATE/tool.calls"
exit 0
STUB

    cat > "$BIN/apt-get" <<'STUB'
#!/bin/sh
printf 'apt-get %s\n' "$*" >> "$LP_STATE/tool.calls"
exit 0
STUB

    cat > "$BIN/pkill" <<'STUB'
#!/bin/sh
# Fake pkill: no match unless the case planted $LP_STATE/pkill.ok (that is how
# "a hand-started process was there and got stopped" is driven).
printf 'pkill %s\n' "$*" >> "$LP_STATE/tool.calls"
[ -f "$LP_STATE/pkill.ok" ] && exit 0
exit 1
STUB

    cat > "$BIN/id" <<'STUB'
#!/bin/sh
# Fake id: -u answers like a normal user (the root check is skipped through
# SETUP_ASSUME_ROOT=1); "id NAME" knows the service user once useradd ran.
if [ "$1" = "-u" ]; then
    printf '1001\n'
    exit 0
fi
if [ -f "$LP_STATE/user.exists" ]; then
    printf 'uid=999(%s) gid=999(%s) groups=999(%s)\n' "$1" "$1" "$1"
    exit 0
fi
printf "id: '%s': no such user\n" "$1" >&2
exit 1
STUB

    cat > "$BIN/useradd" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$LP_STATE/useradd.calls"
: > "$LP_STATE/user.exists"
exit 0
STUB

    cat > "$BIN/chown" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$LP_STATE/chown.calls"
exit 0
STUB

    cat > "$BIN/runuser" <<'STUB'
#!/bin/sh
# Fake runuser: logs the probe, then runs the command for real -- the "can the
# service user reach this checkout" test is `test -x`/`test -r`, and those are
# true here because the checkout is a temp directory.
printf '%s\n' "$*" >> "$LP_STATE/runuser.calls"
if [ "$1" = "-u" ]; then shift 2; fi
[ "${1:-}" = "--" ] && shift
exec "$@"
STUB

    chmod +x "$BIN"/*
}

# ----------------------------------------------------------------- helpers --
new_case() { # new_case NAME -> $DIR
    DIR="$WORK/$1"
    rm -rf "$DIR"
    mkdir -p "$DIR/repo/server" "$DIR/repo/tools" "$DIR/etc/caddy" \
        "$DIR/etc/systemd/system" "$DIR/log"
    cp "$TOP/server/setup.sh" "$DIR/repo/server/setup.sh"
    cp "$TOP/server/uninstall.sh" "$DIR/repo/server/uninstall.sh"
    cp "$TOP/tools/server.lua" "$DIR/repo/tools/server.lua"
    : > "$DIR/ss.conf"
    : > "$DIR/etc/systemd/system/caddy.service"   # Caddy is installed here
}

run_setup() { # run_setup STEM (answers on stdin)
    RC=0
    LP_STATE="$DIR" PATH="$BIN:$PATH" SETUP_ETC="$DIR/etc" SETUP_ASSUME_ROOT=1 \
        LUAJIT="$BIN/luajit" \
        sh "$DIR/repo/server/setup.sh" < "$1" > "$DIR/setup.out" 2>&1 || RC=$?
}

run_uninstall() { # run_uninstall [args...]
    RC=0
    LP_STATE="$DIR" PATH="$BIN:$PATH" SETUP_ETC="$DIR/etc" SETUP_ASSUME_ROOT=1 \
        UNINSTALL_DATA="$DIR/repo/server-data" \
        UNINSTALL_CADDY_DATA="$DIR/caddy" \
        UNINSTALL_KEYRING="$DIR/keyring.gpg" LUAJIT="$BIN/luajit" \
        sh "$DIR/repo/server/uninstall.sh" "$@" < /dev/null \
        > "$DIR/uninstall.out" 2>&1 || RC=$?
}

# Paths inside the case directory that is current right now -- functions, not
# variables, because every case starts a new directory.
unit_path() { printf '%s\n' "$DIR/etc/systemd/system/lua-protect-activate.service"; }
caddy_path() { printf '%s\n' "$DIR/etc/caddy/Caddyfile"; }

# Lines whose trailing spaces/CR are stripped equal to $1, as a count.
count_line() { # count_line FILE LITERAL
    awk -v want="$2" '{ line = $0; sub(/[ \t\r]+$/, "", line); if (line == want) n++ }
        END { print n + 0 }' "$1"
}

# Ports opened/closed through ufw, one call per line ("allow 9443/tcp").
ufw_calls() { cat "$DIR/ufw.calls" 2>/dev/null || true; }

make_stubs

# ------------------------------------------------------------------ case 1 --
header "free :80 (default install)"
new_case free-80
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] && ok "setup exits 0" || bad "setup exits $RC"
if grep -qx '	http_port 80' "$(caddy_path)" 2>/dev/null; then
    ok "Caddyfile sets http_port 80"
else
    bad "no http_port 80 in the Caddyfile"
fi
if ufw_calls | grep -qx 'allow 80/tcp'; then
    ok "firewall opened 80/tcp"
else
    bad "firewall did not open 80/tcp"
fi
if [ -f "$(unit_path)" ] && grep -qx 'User=lua-protect' "$(unit_path)"; then
    ok "unit installed for lua-protect"
else
    bad "unit missing or not for lua-protect"
fi
if ufw_calls | grep -qx 'allow 9443/tcp'; then
    ok "firewall opened the HTTPS port"
else
    bad "HTTPS port not opened"
fi

# ------------------------------------------------------------------ case 2 --
header "busy :80 (xray) -> 8880"
new_case busy-80
printf '80 xray\n' > "$DIR/ss.conf"
printf 'example.com\n\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] && ok "setup exits 0" || bad "setup exits $RC"
grep -q 'Port 80 is already in use (owned by xray)' "$DIR/setup.out" &&
    ok "the owner of :80 is named" || bad "owner of :80 not named"
if grep -qx '	http_port 8880' "$(caddy_path)" 2>/dev/null; then
    ok "Caddyfile sets http_port 8880"
else
    bad "no http_port 8880 in the Caddyfile"
fi
if ufw_calls | grep -qx 'allow 8880/tcp'; then
    ok "firewall opened 8880/tcp"
else
    bad "firewall did not open 8880/tcp"
fi
if ufw_calls | grep -qx 'allow 80/tcp'; then
    bad "firewall still opened 80/tcp"
else
    ok "firewall left :80 alone"
fi
if [ -s "$DIR/fuser.calls" ] || grep -q 'fuser' "$DIR/tool.calls" 2>/dev/null; then
    bad "something was killed or freed"
else
    ok "nothing was killed or freed"
fi

# ------------------------------------------------------------------ case 3 --
header "re-run with :80 still taken (port must not drift, approve switch restarts)"
printf 'example.com\n\nn\n' > "$DIR/answers-rerun"  # HOST, days Enter, open
: > "$DIR/tool.calls"                                # only this run's calls
run_setup "$DIR/answers-rerun"
[ "$RC" = 0 ] && ok "re-run exits 0" || bad "re-run exits $RC"
if grep -qx 'restart lua-protect-activate' "$DIR/tool.calls" 2>/dev/null; then
    ok "the running service was restarted (approve switch takes effect)"
else
    bad "no restart of lua-protect-activate in systemctl calls"
fi
if grep -qx 'enable --now lua-protect-activate' "$DIR/tool.calls" 2>/dev/null; then
    bad "enable --now was used on an already running service"
else
    ok "no enable --now on a running service"
fi
if grep -qx 'ACTIVATION_APPROVE=open' "$DIR/repo/server-data/config.env"; then
    ok "the approve switch reached config.env"
else
    bad "ACTIVATION_APPROVE was not switched to open"
fi
grep -q "previous run's port 8880 reused" "$DIR/setup.out" &&
    ok "the previous port is reused" || bad "no reuse message"
if grep -q 'Caddy HTTP port (outside)' "$DIR/setup.out"; then
    bad "the HTTP port was asked again"
else
    ok "no port question on the re-run"
fi
n=$(grep -cE '^[[:space:]]+http_port ' "$(caddy_path)")
if [ "$n" = 1 ]; then
    ok "still exactly one http_port line"
else
    bad "http_port lines after the re-run: $n"
fi

# ------------------------------------------------------------------ case 4 --
header "partial server-data (must refuse before any question)"
new_case partial-data
mkdir -p "$DIR/repo/server-data"
printf 'ACTIVATION_PORT=18080\n' > "$DIR/repo/server-data/config.env"
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" != 0 ] && ok "setup refuses (exit $RC)" || bad "setup continued on a partial data dir"
grep -q 'is a partial setup' "$DIR/setup.out" &&
    ok "the partial directory is named" || bad "no partial-setup message"
if grep -q 'Domain or IP of this server' "$DIR/setup.out"; then
    bad "a question was asked before the refusal"
else
    ok "no questions were asked"
fi
if [ -f "$(caddy_path)" ]; then
    bad "a Caddyfile was written anyway"
else
    ok "nothing was written"
fi

# ------------------------------------------------------------------ case 5 --
header "uninstall (no purge): block and unit gone, HTTPS port closed, 80 stays"
new_case uninstall-default
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the uninstall failed (exit $RC)"
[ -f "$(unit_path)" ] || bad "the install did not create the unit -- nothing to remove"
: > "$DIR/ufw.calls"                                  # only the uninstall's calls
run_uninstall --yes
[ "$RC" = 0 ] && ok "uninstall exits 0" || bad "uninstall exits $RC"
if [ -f "$(unit_path)" ]; then
    bad "the unit is still there"
else
    ok "the unit was removed"
fi
if grep -q 'lua-protect activation' "$(caddy_path)" 2>/dev/null; then
    bad "the site block is still in the Caddyfile"
else
    ok "the site block was removed"
fi
if grep -q 'Removed the lua-protect site block' "$DIR/uninstall.out"; then
    ok "the block removal was reported"
else
    bad "the block removal was not reported"
fi
if ufw_calls | grep -qx 'delete allow 9443/tcp'; then
    ok "the HTTPS port was closed"
else
    bad "the HTTPS port was not closed"
fi
if ufw_calls | grep -qx 'delete allow 80/tcp'; then
    bad "port 80 was closed without --purge-caddy"
else
    ok "port 80 was left open (Caddy still runs)"
fi

# ------------------------------------------------------------------ case 6 --
header "uninstall --purge-caddy with a custom http_port 8880"
new_case purge-custom-port
printf '80 xray\n' > "$DIR/ss.conf"
printf 'example.com\n\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the purge failed (exit $RC)"
grep -qx '	http_port 8880' "$(caddy_path)" 2>/dev/null ||
    bad "the install before the purge did not produce http_port 8880"
: > "$DIR/ufw.calls"
run_uninstall --purge-caddy --yes
[ "$RC" = 0 ] && ok "uninstall --purge-caddy exits 0" || bad "uninstall exits $RC"
if ufw_calls | grep -qx 'delete allow 8880/tcp'; then
    ok "the custom HTTP port 8880 was closed"
else
    bad "8880 was not closed"
fi
if ufw_calls | grep -qx 'delete allow 80/tcp'; then
    bad "port 80 was closed (it was never ours)"
else
    ok "port 80 was not touched (xray keeps it)"
fi
if grep -q 'Firewall: port 8880 closed' "$DIR/uninstall.out"; then
    ok "the actual port is printed"
else
    bad "the closed port is not printed"
fi

# ------------------------------------------------------------------ case 7 --
header "stock Debian Caddyfile + busy :80 (the placeholder site goes)"
new_case stock-80
printf '80 xray\n' > "$DIR/ss.conf"
printf ':80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n' > "$(caddy_path)"
printf 'example.com\n\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] && ok "setup exits 0" || bad "setup exits $RC"
if [ "$(count_line "$(caddy_path)" ':80 {')" = 0 ]; then
    ok "the stock :80 site is gone"
else
    bad "the stock :80 site is still in the Caddyfile"
fi
grep -q 'Removed the untouched stock Caddy site' "$DIR/setup.out" &&
    ok "removing it is reported" || bad "the removal is not reported"
grep -qx '	http_port 8880' "$(caddy_path)" 2>/dev/null &&
    ok "http_port 8880 written" || bad "no http_port 8880 line"
grep -q 'lua-protect activation' "$(caddy_path)" &&
    ok "our site block is there" || bad "our site block is missing"
grep -q 'validate' "$DIR/caddy.calls" 2>/dev/null &&
    ok "caddy validate ran on the finished file" || bad "caddy validate was not called"

# ------------------------------------------------------------------ case 8 --
header "explicit :80 site + busy :80 (refused before config.env is written)"
new_case explicit-80
printf '80 xray\n' > "$DIR/ss.conf"
printf ':80 {\n\trespond "mine"\n}\n' > "$(caddy_path)"
cp "$(caddy_path)" "$DIR/caddy-before"
printf 'example.com\n\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" != 0 ] && ok "setup refuses (exit $RC)" ||
    bad "setup ran past an explicit :80 site"
grep -q "explicit ':80' site" "$DIR/setup.out" &&
    ok "the :80 site is named" || bad "no explanation of the :80 conflict"
if diff "$DIR/caddy-before" "$(caddy_path)" >/dev/null 2>&1; then
    ok "the Caddyfile is untouched"
else
    bad "the Caddyfile was modified"
fi
if [ -f "$DIR/repo/server-data/config.env" ]; then
    bad "config.env was written before the refusal"
else
    ok "config.env was not written"
fi

# ------------------------------------------------------------------ case 9 --
header "re-run with the previous config and its ports (Enter keeps everything)"
new_case rerun-keep
printf '80 xray\n8880 caddy\n9555 caddy\n18090 luajit\n' > "$DIR/ss.conf"
printf '# lua-protect http_port (added by server/setup.sh; must stay the first block)\n{\n\thttp_port 8880\n}\n\n# lua-protect activation (added by server/setup.sh)\nhttps://example.com:9555 {\n    reverse_proxy 127.0.0.1:18090\n}\n' > "$(caddy_path)"
mkdir -p "$DIR/repo/server-data"
printf 'ACTIVATION_HOST=127.0.0.1\nACTIVATION_PORT=18090\nACTIVATION_DAYS=7\nACTIVATION_APPROVE=open\nACTIVATION_URL=https://example.com:9555/activate\n' > "$DIR/repo/server-data/config.env"
: > "$DIR/repo/server-data/secret.key"
: > "$DIR/repo/server-data/signer.key"
: > "$DIR/service.active"
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] && ok "re-run exits 0" || bad "re-run exits $RC"
cfg="$DIR/repo/server-data/config.env"
grep -qx 'ACTIVATION_DAYS=7' "$cfg" &&
    ok "Enter kept the 7-day lease" || bad "ACTIVATION_DAYS changed to $(sed -n 's/^ACTIVATION_DAYS=//p' "$cfg")"
grep -qx 'ACTIVATION_APPROVE=open' "$cfg" &&
    ok "Enter kept approve=open" || bad "ACTIVATION_APPROVE changed to $(sed -n 's/^ACTIVATION_APPROVE=//p' "$cfg")"
grep -qx 'ACTIVATION_PORT=18090' "$cfg" &&
    ok "Enter kept the backend port 18090" || bad "ACTIVATION_PORT changed to $(sed -n 's/^ACTIVATION_PORT=//p' "$cfg")"
grep -qx 'ACTIVATION_URL=https://example.com:9555/activate' "$cfg" &&
    ok "Enter kept the HTTPS port 9555" || bad "ACTIVATION_URL changed to $(sed -n 's/^ACTIVATION_URL=//p' "$cfg")"
grep -q "previous run's service" "$DIR/setup.out" &&
    ok "the previous run's own service is recognised" || bad "no 'previous run's service' line"
if grep -q 'Leave it running and stop it yourself later' "$DIR/setup.out"; then
    bad "STOP_MANUAL was asked about our own service"
else
    ok "no STOP_MANUAL prompt for our own service"
fi
if grep -q 'Caddy HTTP port (outside)' "$DIR/setup.out"; then
    bad "the HTTP port was asked again on the re-run"
else
    ok "no HTTP port question on the re-run"
fi

# ----------------------------------------------------------------- case 10 --
header "operator's global block saved with trailing space/CR (http_port goes inside)"
new_case global-trailing
printf '{   \r\n\temail admin@example.com\r\n}\r\n' > "$(caddy_path)"
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] && ok "setup exits 0" || bad "setup exits $RC"
n=$(count_line "$(caddy_path)" '{')
if [ "$n" = 1 ]; then
    ok "still exactly one global block"
else
    bad "global blocks in the Caddyfile: $n"
fi
grep -qx '	http_port 80' "$(caddy_path)" 2>/dev/null &&
    ok "http_port written inside the existing block" || bad "no http_port line"
grep -q 'Set http_port 80 inside the Caddyfile' "$DIR/setup.out" &&
    ok "it is reported as the operator's block" || bad "the block was not recognised"
if [ "$(grep -c 'email admin@example.com' "$(caddy_path)")" = 1 ]; then
    ok "the operator's email directive is still there"
else
    bad "the email directive was lost or duplicated"
fi

# ----------------------------------------------------------------- case 11 --
header "directive added inside our block survives a re-run"
new_case email-kept
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the first install failed (exit $RC)"
awk '{ print; if ($0 ~ /^[ \t]*http_port /) print "\temail admin@example.com" }' \
    "$(caddy_path)" > "$DIR/cf.in" && cat "$DIR/cf.in" > "$(caddy_path)"
printf 'example.com\n\n\n' > "$DIR/answers-rerun"
run_setup "$DIR/answers-rerun"
[ "$RC" = 0 ] && ok "re-run exits 0" || bad "re-run exits $RC"
if [ "$(grep -c 'email admin@example.com' "$(caddy_path)")" = 1 ]; then
    ok "the email directive survived exactly once"
else
    bad "email directive count after the re-run: $(grep -c 'email admin@example.com' "$(caddy_path)")"
fi
if [ "$(grep -c '^	http_port ' "$(caddy_path)")" = 1 ]; then
    ok "still exactly one http_port line"
else
    bad "http_port lines: $(grep -c '^	http_port ' "$(caddy_path)")"
fi
if awk '/email admin@example.com/ { e = NR } /lua-protect activation/ { a = NR }
    END { exit(e && a && e < a ? 0 : 1) }' "$(caddy_path)"; then
    ok "the directive is still inside the global block"
else
    bad "the directive moved out of the global block"
fi

# ----------------------------------------------------------------- case 12 --
header "caddy validate rejects the file (the backup is restored, nothing restarts)"
new_case validate-fail
printf 'example.org {\n\trespond "hi"\n}\n' > "$(caddy_path)"
cp "$(caddy_path)" "$DIR/caddy-before"
: > "$DIR/caddy.validate.fail"
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" != 0 ] && ok "setup refuses (exit $RC)" ||
    bad "setup continued after caddy validate failed"
grep -q 'Restored the previous Caddyfile from' "$DIR/setup.out" &&
    ok "the restore is reported" || bad "no restore message"
if diff "$DIR/caddy-before" "$(caddy_path)" >/dev/null 2>&1; then
    ok "the Caddyfile is byte-for-byte what it was"
else
    bad "the Caddyfile was not restored"
fi
if grep -q 'restart caddy' "$DIR/tool.calls" 2>/dev/null; then
    bad "Caddy was restarted anyway"
else
    ok "Caddy was not restarted"
fi

# ----------------------------------------------------------------- case 13 --
header "plain uninstall: our http_port line goes with the block"
new_case http-port-gone
printf '80 xray\n' > "$DIR/ss.conf"
printf 'example.com\n\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the uninstall failed (exit $RC)"
if [ "$(count_line "$(caddy_path)" '# lua-protect http_port (added by server/setup.sh; must stay the first block)')" = 1 ]; then
    ok "the install left our http_port block"
else
    bad "no http_port marker before the uninstall"
fi
run_uninstall --yes
[ "$RC" = 0 ] && ok "uninstall exits 0" || bad "uninstall exits $RC"
if grep -q 'lua-protect http_port' "$(caddy_path)" 2>/dev/null; then
    bad "our http_port marker is still in the Caddyfile"
else
    ok "the http_port marker is gone"
fi
if grep -qE '^[[:space:]]+http_port[[:space:]]' "$(caddy_path)" 2>/dev/null; then
    bad "an http_port line is still in the Caddyfile"
else
    ok "no http_port line is left"
fi
grep -q 'Removed our http_port option from' "$DIR/uninstall.out" &&
    ok "the removal is reported" || bad "the removal is not reported"

# ----------------------------------------------------------------- case 14 --
header "purge refuses an import (and /etc/caddy is untouched)"
new_case purge-import
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the purge failed (exit $RC)"
printf '\nimport snippets/extra.caddy\n' >> "$(caddy_path)"
cp "$(caddy_path)" "$DIR/caddy-before"
: > "$DIR/tool.calls"
run_uninstall --purge-caddy --yes
[ "$RC" != 0 ] && ok "uninstall refuses (exit $RC)" || bad "purge ran over an import"
grep -q 'still serves something that is not ours' "$DIR/uninstall.out" &&
    ok "it says why" || bad "no explanation for the refusal"
if diff "$DIR/caddy-before" "$(caddy_path)" >/dev/null 2>&1; then
    ok "the Caddyfile is byte-for-byte untouched"
else
    bad "the Caddyfile was edited"
fi
if grep -q 'remove -y caddy' "$DIR/tool.calls" 2>/dev/null; then
    bad "the package was removed anyway"
else
    ok "the package was not removed"
fi
if [ -d "$DIR/etc/caddy" ]; then
    ok "/etc/caddy is still there"
else
    bad "/etc/caddy was deleted"
fi

# ----------------------------------------------------------------- case 15 --
header "purge refuses a braceless site address"
new_case purge-braceless
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the purge failed (exit $RC)"
printf '\nexample.org\n' >> "$(caddy_path)"
run_uninstall --purge-caddy --yes
[ "$RC" != 0 ] && ok "uninstall refuses (exit $RC)" ||
    bad "purge ran over a braceless address"
grep -q 'still serves something that is not ours' "$DIR/uninstall.out" &&
    ok "it says why" || bad "no explanation for the refusal"

# ----------------------------------------------------------------- case 16 --
header "purge with the untouched stock :80 site left behind (allowed)"
new_case purge-stock
printf ':80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n' > "$(caddy_path)"
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the purge failed (exit $RC)"
if [ "$(count_line "$(caddy_path)" ':80 {')" = 1 ]; then
    ok "the stock site is there before the purge"
else
    bad "the stock site is not there to test"
fi
run_uninstall --purge-caddy --yes
[ "$RC" = 0 ] && ok "uninstall --purge-caddy exits 0" ||
    bad "the stock site blocked the purge (exit $RC)"
grep -q 'Removed the Caddy package' "$DIR/uninstall.out" &&
    ok "the package was removed" || bad "the package was not removed"
if [ -d "$DIR/etc/caddy" ]; then
    bad "/etc/caddy is still there"
else
    ok "/etc/caddy is gone"
fi

# ----------------------------------------------------------------- case 17 --
header "no unit (nohup path): the hand-started Caddy is stopped too"
new_case nohup-stop
printf 'example.com\n\n\n' > "$DIR/answers"
run_setup "$DIR/answers"
[ "$RC" = 0 ] || bad "the install before the uninstall failed (exit $RC)"
rm -f "$(unit_path)"                              # as if setup.sh ran without systemd
rm -f "$DIR/etc/systemd/system/caddy.service"     # and Caddy had no unit either
: > "$DIR/pkill.ok"                               # a hand-started process is there
: > "$DIR/tool.calls"
run_uninstall --yes
[ "$RC" = 0 ] && ok "uninstall exits 0" || bad "uninstall exits $RC"
if grep -qF "pkill -TERM -f caddy run --config $(caddy_path)" "$DIR/tool.calls"; then
    ok "the hand-started Caddy was stopped"
else
    bad "the hand-started Caddy was not stopped"
fi
grep -q 'Stopped the hand-started Caddy' "$DIR/uninstall.out" &&
    ok "it is reported" || bad "it is not reported"
if grep -q 'pkill -TERM -f activate_server' "$DIR/tool.calls"; then
    ok "the hand-started backend is still stopped too"
else
    bad "the backend pkill is gone"
fi

# --------------------------------------------------------------------- end --
printf '\n== summary: %d passed, %d failed ==\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ] || exit 1
exit 0
