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

    for name in systemctl caddy; do
        cat > "$BIN/$name" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$LP_STATE/tool.calls"
exit 0
STUB
    done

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
# Nothing to kill: the cases that get here all have a systemd unit.
printf 'pkill %s\n' "$*" >> "$LP_STATE/tool.calls"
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
    mkdir -p "$DIR/repo/server" "$DIR/repo/tools" "$DIR/etc/caddy" "$DIR/log"
    cp "$TOP/server/setup.sh" "$DIR/repo/server/setup.sh"
    cp "$TOP/server/uninstall.sh" "$DIR/repo/server/uninstall.sh"
    cp "$TOP/tools/server.lua" "$DIR/repo/tools/server.lua"
    : > "$DIR/ss.conf"
}

run_setup() { # run_setup STEM (answers on stdin)
    RC=0
    LP_STATE="$DIR" PATH="$BIN:$PATH" SETUP_ETC="$DIR/etc" SETUP_ASSUME_ROOT=1 \
        sh "$DIR/repo/server/setup.sh" < "$1" > "$DIR/setup.out" 2>&1 || RC=$?
}

run_uninstall() { # run_uninstall [args...]
    RC=0
    LP_STATE="$DIR" PATH="$BIN:$PATH" SETUP_ETC="$DIR/etc" SETUP_ASSUME_ROOT=1 \
        UNINSTALL_DATA="$DIR/repo/server-data" \
        UNINSTALL_CADDY_DATA="$DIR/caddy" \
        UNINSTALL_KEYRING="$DIR/keyring.gpg" \
        sh "$DIR/repo/server/uninstall.sh" "$@" < /dev/null \
        > "$DIR/uninstall.out" 2>&1 || RC=$?
}

# Paths inside the case directory that is current right now -- functions, not
# variables, because every case starts a new directory.
unit_path() { printf '%s\n' "$DIR/etc/systemd/system/lua-protect-activate.service"; }
caddy_path() { printf '%s\n' "$DIR/etc/caddy/Caddyfile"; }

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
header "re-run with :80 still taken (the port must not drift)"
printf 'example.com\n' > "$DIR/answers-rerun"        # HOST, then EOF
run_setup "$DIR/answers-rerun"
[ "$RC" = 0 ] && ok "re-run exits 0" || bad "re-run exits $RC"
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

# --------------------------------------------------------------------- end --
printf '\n== summary: %d passed, %d failed ==\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ] || exit 1
exit 0
