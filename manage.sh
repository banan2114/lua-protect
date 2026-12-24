#!/bin/sh
# manage.sh -- the one entry point for everything in this checkout.
#
#   sh manage.sh              interactive CLI menu, loops until you quit
#                             (start here if unsure)
#   sh manage.sh --help       every subcommand
#
# Each subcommand delegates to the script that already does the work --
# this file owns no behaviour of its own beyond choosing, translating
# you to the right door, and (for `doctor` with no server yet) telling
# you which prerequisites are missing:
#
#   protect [script] [--embed]  tools/protect.sh      (build a protected,
#                               activation-gated, optionally one-file app)
#   clean [--dry-run] [--yes]   tools/clean.sh        (build garbage out;
#                               server-data/ and tracked files survive)
#   server-setup                server/setup.sh       (first install /
#                               domain move; needs root, it says so)
#   server-uninstall [flags]    server/uninstall.sh   (roll it all back)
#   server <verb> ...           tools/server.lua      (init/doctor/run/
#                               status/approve --days/deny/revoke/...)
#   status|doctor|run|approve|deny|revoke|unrevoke ...
#                               same verbs, without the `server` prefix
#
# `make <target>` keeps working throughout (check: test, lint, docs);
# this script is the beginner-facing front door over the same pieces.
set -eu

cd "$(dirname "$0")"
ROOT=$(pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

LUAJIT_BIN=${LP_LUAJIT:-${LUAJIT:-luajit}}

usage() {
    cat <<'EOF'
usage: sh manage.sh [command] [args]

  (no command)        interactive menu (loops until you quit)
  protect [script] [--embed|--no-embed] [--yes]
                      build a protected, activation-gated artifact
                      (tools/protect.sh; one file with --embed, the
                      Windows default)
  clean [--dry-run] [--yes]
                      remove generated build garbage (tools/clean.sh;
                      server-data/ and tracked files are never touched)
  server-setup        install/repair the activation server with Caddy
                      and TLS (server/setup.sh; run with sudo)
  server-uninstall [flags]
                      roll the server setup back (server/uninstall.sh;
                      --purge-data / --purge-caddy widen it)
  server <verb> ...   server administration (tools/server.lua):
                        init | doctor | run | status
                        approve --hwid HEX [--days N]
                        deny --hwid HEX | revoke --fp HEX | unrevoke --fp HEX
  doctor              if a server-data/ exists: its doctor. Otherwise:
                      which prerequisites (luajit, compiler, python3)
                      are present or missing.
  status|run|approve|deny|revoke|unrevoke ...
                      shorthand for `server <verb> ...`

Every command keeps the flags of the script it delegates to; run e.g.
`sh manage.sh protect --help`. LP_LUAJIT picks the luajit binary where
one is needed.
EOF
}

server_lua() { # server_lua VERB [args...] -- run, do not exec: the menu
    # loop needs the shell alive afterwards to come back to the menu.
    _verb=$1; shift
    command -v "$LUAJIT_BIN" >/dev/null 2>&1 \
        || die "$LUAJIT_BIN not found -- install LuaJIT first (Linux: sudo apt install luajit; macOS: brew install luajit; Windows: MSYS2/Git Bash with luajit on PATH)"
    LUAJIT=$LUAJIT_BIN "$LUAJIT_BIN" tools/server.lua "$_verb" "$@"
}

cfg_value() { # cfg_value KEY FILE -- first KEY=value, or empty
    sed -n "s/^$1=//p" "$2" 2>/dev/null | head -n 1
}

need_luajit() {
    if command -v "$LUAJIT_BIN" >/dev/null 2>&1; then return 0; fi
    say "luajit not found ($LUAJIT_BIN) -- install LuaJIT first:"
    say "  Linux: sudo apt install luajit   macOS: brew install luajit"
    say "  Windows: MSYS2/Git Bash with luajit on PATH (or LP_LUAJIT=...)"
    return 1
}

doctor() {
    # A configured server gets the real doctor (keys, ports, config).
    # Without one, the useful question is "can this machine build and
    # serve at all", which is a prerequisite checklist, not an error.
    if [ -f server-data/config.env ] || [ "$#" -gt 0 ]; then
        _rc=0
        server_lua doctor "$@" || _rc=$?
        return $_rc
    fi
    _missing=0
    _have() { if command -v "$1" >/dev/null 2>&1; then say "  [ok]   $1"; else say "  [miss] $1"; _missing=1; fi }
    say "No server-data/config.env yet -- prerequisites for building and serving:"
    _have "$LUAJIT_BIN"
    case "$(uname -s 2>/dev/null || printf unknown)" in
        MINGW*|MSYS*|CYGWIN*)
            _have gcc
            say "         (Windows: the builder compiles ox.dll with it)"
            ;;
        *)
            _have make
            _have cc
            ;;
    esac
    _have python3
    _have curl
    [ -f server/activate_server.py ] && say "  [ok]   server/activate_server.py" \
        || { say "  [miss] server/activate_server.py (run from a lua-protect checkout)"; _missing=1; }
    say ""
    if [ "$_missing" = "1" ]; then
        say "Install the missing pieces, then either:"
        say "  sudo sh server/setup.sh      (server + Caddy + TLS, the VPS way)"
        say "  sh manage.sh server init     (keys/config only, you run the rest)"
        return 1
    fi
    say "All prerequisites present. Next:"
    say "  sudo sh server/setup.sh      (server + Caddy + TLS, the VPS way)"
    say "  sh manage.sh server init     (keys/config only, you run the rest)"
    say "  sh manage.sh protect app.lua (build first, server can come later)"
}

menu_header() {
    say "=================================================="
    say "  lua-protect"
    say "=================================================="
    if command -v "$LUAJIT_BIN" >/dev/null 2>&1; then
        _ver=$("$LUAJIT_BIN" -v 2>&1 | head -n 1)
    else
        _ver="NOT FOUND"
    fi
    say "  luajit:   $_ver"
    if [ -f server-data/config.env ]; then
        _port=$(cfg_value ACTIVATION_PORT server-data/config.env)
        _mode=$(cfg_value ACTIVATION_APPROVE server-data/config.env)
        _health=""
        if command -v curl >/dev/null 2>&1 && [ -n "$_port" ]; then
            _health=$(curl -fsS -m 1 "http://127.0.0.1:$_port/health" 2>/dev/null || true)
        fi
        if [ "$_health" = "ok" ]; then
            say "  server:   running on port ${_port} (approve=${_mode:-open})"
        else
            say "  server:   configured (port ${_port:-?}, approve=${_mode:-open}) but not answering"
        fi
    else
        say "  server:   not set up yet (no server-data/)"
    fi
    say ""
}

menu_pause() {
    printf '\nPress Enter to return to the menu...' >&2
    _pause=""
    IFS= read -r _pause || _pause=""
}

menu() {
    while :; do
        if [ -t 1 ] && [ -n "${TERM:-}" ]; then clear >/dev/null 2>&1 || true; fi
        menu_header
        say "What do you want to do?"
        say "  1  Protect a script (artifact + module beside it)"
        say "  2  Protect a script -- ONE FILE (module embedded)"
        say "  3  Clean build garbage"
        say "  4  Set up the activation server (first time / new domain)"
        say "  5  Roll back the activation server"
        say "  6  Server status (who is waiting, subscriptions)"
        say "  7  Approve a machine (add --days for a subscription)"
        say "  8  Run the server in this terminal (Ctrl-C stops it)"
        say "  9  Doctor (prerequisites / server health check)"
        say "  S  Smoke test (quick sanity check)"
        say "  0  Quit"
        printf 'Choice: ' >&2
        _choice=""
        IFS= read -r _choice || _choice=""
        case "$_choice" in
            0|q|Q|"")
                say "Bye."
                return 0
                ;;
            1)
                if need_luajit; then sh tools/protect.sh --no-embed || true; fi
                menu_pause ;;
            2)
                if need_luajit; then sh tools/protect.sh --embed || true; fi
                menu_pause ;;
            3) sh tools/clean.sh || true; menu_pause ;;
            4) sh server/setup.sh || true; menu_pause ;;
            5) sh server/uninstall.sh || true; menu_pause ;;
            6) if need_luajit; then server_lua status || true; fi; menu_pause ;;
            7)
                if need_luajit; then
                    printf 'Machine id (HWID, 32 hex) to approve: ' >&2
                    _hwid=""; IFS= read -r _hwid || _hwid=""
                    if [ -z "$_hwid" ]; then
                        say "No machine id given -- nothing approved."
                    else
                        printf 'Subscription days (Enter = forever): ' >&2
                        _days=""; IFS= read -r _days || _days=""
                        if [ -n "$_days" ]; then
                            server_lua approve --hwid "$_hwid" --days "$_days" || true
                        else
                            server_lua approve --hwid "$_hwid" || true
                        fi
                    fi
                fi
                menu_pause ;;
            8) if need_luajit; then server_lua run || true; fi; menu_pause ;;
            9) doctor || true; menu_pause ;;
            s|S)
                if need_luajit; then "$LUAJIT_BIN" tests/smoke.lua || true; fi
                menu_pause ;;
            *) say "Unknown choice '$_choice' -- enter a number from the menu, or 0 to quit." ;;
        esac
    done
}

# ------------------------------------------------------------------- main
_command=${1:-}
case "$_command" in
    ""|menu) menu ;;
    -h|--help|help) usage ;;
    protect|build) shift; exec sh tools/protect.sh "$@" ;;
    clean) shift; exec sh tools/clean.sh "$@" ;;
    server-setup) shift; exec sh server/setup.sh "$@" ;;
    server-uninstall|uninstall) shift; exec sh server/uninstall.sh "$@" ;;
    server)
        shift
        _verb=${1:-}
        [ -n "$_verb" ] || die "server needs a verb: init|doctor|run|status|approve|deny|revoke|unrevoke"
        shift
        if [ "$_verb" = "doctor" ]; then doctor "$@"; else server_lua "$_verb" "$@"; fi
        ;;
    doctor) shift; doctor "$@" ;;
    status|run|init|approve|deny|revoke|unrevoke)
        _verb=$_command; shift; server_lua "$_verb" "$@" ;;
    *) die "unknown command '$_command' (see: sh manage.sh --help)" ;;
esac
