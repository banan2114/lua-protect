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

_status_capture() {
    if command -v "$LUAJIT_BIN" >/dev/null 2>&1; then
        _ver=$("$LUAJIT_BIN" -v 2>&1 | head -n 1)
        _ver=${_ver%% --*}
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
}

_status_cache=""
menu_status_lines() {
    if [ -z "$_status_cache" ]; then
        _status_cache=$(_status_capture)
    fi
    printf '%s\n' "$_status_cache" | while IFS= read -r _sl; do
        if [ "${_erase_eol:-0}" = "1" ]; then
            printf '%s%s\033[K\n' "$_PAD" "$_sl"
        else
            printf '%s%s\n' "$_PAD" "$_sl"
        fi
    done
}

menu_header() {
    say "=================================================="
    say "  lua-protect"
    say "=================================================="
    menu_status_lines
    say ""
}

# The banners. Colour is a horizontal blood-red gradient (bright red
# at the left edge fading to dark maroon at the right), precomputed
# into the art lines below as \033[38;2;R;0;0m codes every few columns
# and expanded with printf %b; NO_COLOR (or a dumb terminal) strips
# the codes with sed and prints the plain art (literal backslashes in
# the figlet are doubled in the stored lines for %b). print_art picks
# the wide ANSI-shadow block letters when the terminal fits them (at
# least 106 columns and 27 rows), else the compact pure-ASCII figlet.
_COLOR=0
_PAD=""
_BIGART=0
# Minimum terminal size for the arrow menu: the compact block is 72x22,
# and below that its painted lines wrap and in-place repaints smear, so
# menu() (at startup) and the resize check (while running) fall back
# to the numbered menu instead.
_MIN_COLS=72
_MIN_ROWS=22
# Size of the last render_menu paint; a following paint at a different
# size means the terminal was resized and the emulator reflowed the
# buffer, so render_menu fully clears before painting.
_paint_cols=""
_paint_rows=""
print_art_big() {
    while IFS= read -r _art_line; do
        if [ "$_COLOR" = "1" ]; then
            printf '%s%b\033[K\n' "$_PAD" "$_art_line"
        else
            printf '%s%b\033[K\n' "$_PAD" "$(printf '%s' "$_art_line" | sed 's/\\033\[[0-9;]*m//g')"
        fi
    done <<'ART_EOF'
\033[38;2;255;0;0m ██▓  \033[38;2;246;0;0m   █  \033[38;2;236;0;0m  ██  \033[38;2;226;0;0m▄▄▄   \033[38;2;217;0;0m    ██\033[38;2;207;0;0m▓███  \033[38;2;197;0;0m ██▀██\033[38;2;187;0;0m█   ▒█\033[38;2;178;0;0m████  \033[38;2;168;0;0m▄▄▄███\033[38;2;158;0;0m██▓▓██\033[38;2;149;0;0m███  ▄\033[38;2;139;0;0m████▄ \033[38;2;129;0;0m ▄▄▄██\033[38;2;119;0;0m███▓ ▒\033[38;2;110;0;0m█████ \033[38;2;100;0;0m  ██▀█\033[38;2;90;0;0m██\033[0m
\033[38;2;255;0;0m▓██▒  \033[38;2;246;0;0m   ██ \033[38;2;236;0;0m ▓██▒▒\033[38;2;226;0;0m████▄ \033[38;2;217;0;0m   ▓██\033[38;2;207;0;0m░  ██▒\033[38;2;197;0;0m▓██ ▒ \033[38;2;187;0;0m██▒▒██\033[38;2;178;0;0m▒  ██▒\033[38;2;168;0;0m▓  ██▒\033[38;2;158;0;0m ▓▒▓█ \033[38;2;149;0;0m  ▀ ▒█\033[38;2;139;0;0m█▀ ▀█ \033[38;2;129;0;0m ▓  ██\033[38;2;119;0;0m▒ ▓▒▒█\033[38;2;110;0;0m█▒  ██\033[38;2;100;0;0m▒▓██ ▒\033[38;2;90;0;0m ██▒\033[0m
\033[38;2;255;0;0m▒██░  \033[38;2;246;0;0m  ▓██ \033[38;2;236;0;0m ▒██░▒\033[38;2;226;0;0m██  ▀█\033[38;2;217;0;0m▄  ▓██\033[38;2;207;0;0m░ ██▓▒\033[38;2;197;0;0m▓██ ░▄\033[38;2;187;0;0m█ ▒▒██\033[38;2;178;0;0m░  ██▒\033[38;2;168;0;0m▒ ▓██░\033[38;2;158;0;0m ▒░▒██\033[38;2;149;0;0m█   ▒▓\033[38;2;139;0;0m█    ▄\033[38;2;129;0;0m ▒ ▓██\033[38;2;119;0;0m░ ▒░▒█\033[38;2;110;0;0m█░  ██\033[38;2;100;0;0m▒▓██ ░\033[38;2;90;0;0m▄█ ▒\033[0m
\033[38;2;255;0;0m▒██░  \033[38;2;246;0;0m  ▓▓█ \033[38;2;236;0;0m ░██░░\033[38;2;226;0;0m██▄▄▄▄\033[38;2;217;0;0m██ ▒██\033[38;2;207;0;0m▄█▓▒ ▒\033[38;2;197;0;0m▒██▀▀█\033[38;2;187;0;0m▄  ▒██\033[38;2;178;0;0m   ██░\033[38;2;168;0;0m░ ▓██▓\033[38;2;158;0;0m ░ ▒▓█\033[38;2;149;0;0m  ▄ ▒▓\033[38;2;139;0;0m▓▄ ▄██\033[38;2;129;0;0m▒░ ▓██\033[38;2;119;0;0m▓ ░ ▒█\033[38;2;110;0;0m█   ██\033[38;2;100;0;0m░▒██▀▀\033[38;2;90;0;0m█▄\033[0m
\033[38;2;255;0;0m░█████\033[38;2;246;0;0m█▒▒▒██\033[38;2;236;0;0m███▓  \033[38;2;226;0;0m▓█   ▓\033[38;2;217;0;0m██▒▒██\033[38;2;207;0;0m▒ ░  ░\033[38;2;197;0;0m░██▓ ▒\033[38;2;187;0;0m██▒░ █\033[38;2;178;0;0m███▓▒░\033[38;2;168;0;0m  ▒██▒\033[38;2;158;0;0m ░ ░▒█\033[38;2;149;0;0m███▒▒ \033[38;2;139;0;0m▓███▀ \033[38;2;129;0;0m░  ▒██\033[38;2;119;0;0m▒ ░ ░ \033[38;2;110;0;0m████▓▒\033[38;2;100;0;0m░░██▓ \033[38;2;90;0;0m▒██▒\033[0m
\033[38;2;255;0;0m░ ▒░▓ \033[38;2;246;0;0m ░░▒▓▒\033[38;2;236;0;0m ▒ ▒  \033[38;2;226;0;0m▒▒   ▓\033[38;2;217;0;0m▒█░▒▓▒\033[38;2;207;0;0m░ ░  ░\033[38;2;197;0;0m░ ▒▓ ░\033[38;2;187;0;0m▒▓░░ ▒\033[38;2;178;0;0m░▒░▒░ \033[38;2;168;0;0m  ▒ ░░\033[38;2;158;0;0m   ░░ \033[38;2;149;0;0m▒░ ░░ \033[38;2;139;0;0m░▒ ▒  \033[38;2;129;0;0m░  ▒ ░\033[38;2;119;0;0m░   ░ \033[38;2;110;0;0m▒░▒░▒░\033[38;2;100;0;0m ░ ▒▓ \033[38;2;90;0;0m░▒▓░\033[0m
\033[38;2;255;0;0m░ ░ ▒ \033[38;2;246;0;0m ░░░▒░\033[38;2;236;0;0m ░ ░  \033[38;2;226;0;0m ▒   ▒\033[38;2;217;0;0m▒ ░░▒ \033[38;2;207;0;0m░     \033[38;2;197;0;0m  ░▒ ░\033[38;2;187;0;0m ▒░  ░\033[38;2;178;0;0m ▒ ▒░ \033[38;2;168;0;0m    ░ \033[38;2;158;0;0m    ░ \033[38;2;149;0;0m░  ░  \033[38;2;139;0;0m░  ▒  \033[38;2;129;0;0m     ░\033[38;2;119;0;0m      \033[38;2;110;0;0m░ ▒ ▒░\033[38;2;100;0;0m   ░▒ \033[38;2;90;0;0m░ ▒░\033[0m
\033[38;2;255;0;0m  ░ ░ \033[38;2;246;0;0m   ░░░\033[38;2;236;0;0m ░ ░  \033[38;2;226;0;0m ░   ▒\033[38;2;217;0;0m   ░░ \033[38;2;207;0;0m      \033[38;2;197;0;0m  ░░  \033[38;2;187;0;0m ░ ░ ░\033[38;2;178;0;0m ░ ▒  \033[38;2;168;0;0m  ░   \033[38;2;158;0;0m      \033[38;2;149;0;0m░   ░ \033[38;2;139;0;0m      \033[38;2;129;0;0m   ░  \033[38;2;119;0;0m    ░ \033[38;2;110;0;0m░ ░ ▒ \033[38;2;100;0;0m   ░░ \033[38;2;90;0;0m  ░\033[0m
\033[38;2;255;0;0m    ░ \033[38;2;246;0;0m ░   ░\033[38;2;236;0;0m      \033[38;2;226;0;0m     ░\033[38;2;217;0;0m  ░   \033[38;2;207;0;0m      \033[38;2;197;0;0m   ░  \033[38;2;187;0;0m      \033[38;2;178;0;0m ░ ░  \033[38;2;168;0;0m      \033[38;2;158;0;0m      \033[38;2;149;0;0m░  ░░ \033[38;2;139;0;0m░     \033[38;2;129;0;0m      \033[38;2;119;0;0m      \033[38;2;110;0;0m  ░ ░ \033[38;2;100;0;0m    ░\033[0m
\033[38;2;255;0;0m      \033[38;2;246;0;0m      \033[38;2;236;0;0m      \033[38;2;226;0;0m      \033[38;2;217;0;0m      \033[38;2;207;0;0m      \033[38;2;197;0;0m      \033[38;2;187;0;0m      \033[38;2;178;0;0m      \033[38;2;168;0;0m      \033[38;2;158;0;0m      \033[38;2;149;0;0m    ░\033[0m
ART_EOF
    if [ "$_COLOR" = "1" ]; then
        printf '%s\033[38;2;140;0;0m  lua-protect - protect, serve, approve, clean\033[0m\033[K\n' "$_PAD"
    else
        printf '%s  lua-protect - protect, serve, approve, clean\033[K\n' "$_PAD"
    fi
}

print_art_small() {
    while IFS= read -r _art_line; do
        if [ "$_COLOR" = "1" ]; then
            printf '%s%b\033[K\n' "$_PAD" "$_art_line"
        else
            printf '%s%b\033[K\n' "$_PAD" "$(printf '%s' "$_art_line" | sed 's/\\033\[[0-9;]*m//g')"
        fi
    done <<'ART_EOF'
\033[38;2;255;0;0m   _\033[38;2;241;0;0m_  _\033[38;2;227;0;0m_   \033[38;2;213;0;0m    \033[38;2;199;0;0m    \033[38;2;185;0;0m    \033[38;2;170;0;0m    \033[38;2;156;0;0m    \033[38;2;142;0;0m    \033[38;2;128;0;0m    \033[38;2;114;0;0m    \033[38;2;100;0;0m  _\033[0m
\033[38;2;255;0;0m  | \033[38;2;241;0;0m \\/ \033[38;2;227;0;0m | _\033[38;2;213;0;0m_ _ \033[38;2;199;0;0m_ __\033[38;2;185;0;0m   _\033[38;2;170;0;0m_ _ \033[38;2;156;0;0m __ \033[38;2;142;0;0m_  _\033[38;2;128;0;0m__  \033[38;2;114;0;0m  __\033[38;2;100;0;0m_| |\033[0m
\033[38;2;255;0;0m  | \033[38;2;241;0;0m|\\/|\033[38;2;227;0;0m |/ \033[38;2;213;0;0m_` |\033[38;2;199;0;0m '_ \033[38;2;185;0;0m\\ / \033[38;2;170;0;0m_` |\033[38;2;156;0;0m/ _`\033[38;2;142;0;0m |/ \033[38;2;128;0;0m_ \\ \033[38;2;114;0;0m / _\033[38;2;100;0;0m \\| \033[38;2;85;0;0m|\033[0m
\033[38;2;255;0;0m  | \033[38;2;241;0;0m|  |\033[38;2;227;0;0m | (\033[38;2;213;0;0m_| |\033[38;2;199;0;0m | |\033[38;2;185;0;0m | (\033[38;2;170;0;0m_| |\033[38;2;156;0;0m (_|\033[38;2;142;0;0m |  \033[38;2;128;0;0m__/ \033[38;2;114;0;0m|  _\033[38;2;100;0;0m_/ |\033[0m
\033[38;2;255;0;0m  |_\033[38;2;241;0;0m|  |\033[38;2;227;0;0m_|\\_\033[38;2;213;0;0m_,_|\033[38;2;199;0;0m_| |\033[38;2;185;0;0m_|\\_\033[38;2;170;0;0m_,_|\033[38;2;156;0;0m\\__,\033[38;2;142;0;0m |\\_\033[38;2;128;0;0m__| \033[38;2;114;0;0m \\__\033[38;2;100;0;0m_||_\033[38;2;85;0;0m|\033[0m
\033[38;2;255;0;0m    \033[38;2;241;0;0m    \033[38;2;227;0;0m    \033[38;2;213;0;0m    \033[38;2;199;0;0m    \033[38;2;185;0;0m    \033[38;2;170;0;0m    \033[38;2;156;0;0m|___\033[38;2;142;0;0m/\033[0m
ART_EOF
    if [ "$_COLOR" = "1" ]; then
        printf '%s\033[38;2;140;0;0m  lua-protect - protect, serve, approve, clean\033[0m\033[K\n' "$_PAD"
    else
        printf '%s  lua-protect - protect, serve, approve, clean\033[K\n' "$_PAD"
    fi
}

# print_art -- the big shadow banner when the terminal fits it (size
# from stty size; stdin is the terminal in menu mode), compact else.
print_art() { # variant + padding decided by render_menu (centering)
    if [ "${_BIGART:-0}" = "1" ]; then print_art_big; else print_art_small; fi
}

item_label() {
    case "$1" in
        1) printf '%s' "Protect a script -- ONE FILE (module embedded)" ;;
        2) printf '%s' "Doctor (prerequisites / server health check)" ;;
        3) printf '%s' "Set up the activation server (first time / new domain)" ;;
        4) printf '%s' "Server status (who is waiting, subscriptions)" ;;
        5) printf '%s' "Approve a machine (add --days for a subscription)" ;;
        6) printf '%s' "Run the server here (Ctrl-C stops it)" ;;
        7) printf '%s' "Clean build garbage" ;;
        8) printf '%s' "Roll back the activation server" ;;
        9) printf '%s' "Smoke test (quick sanity check)" ;;
    esac
}

# run_action N -- do menu item N and return (the loops own the pause and
# the next screen; delegates run with the terminal back in cooked mode).
# need_config -- 0 when a server config exists; otherwise say so in
# menu language (the raw server.lua error is for the CLI, not here).
need_config() {
    if [ -f server-data/config.env ]; then return 0; fi
    say "Server not set up yet -- item 3 (Set up the activation server) creates"
    say "server-data/, item 2 (Doctor) checks the prerequisites."
    return 1
}

run_action() {
    case "$1" in
        1) if need_luajit; then sh tools/protect.sh --embed --target windows || true; fi ;;
        2) doctor || true ;;
        3) sh server/setup.sh || true ;;
        4) if need_luajit && need_config; then server_lua status || true; fi ;;
        5)
            if need_luajit && need_config; then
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
            ;;
        6) if need_luajit && need_config; then server_lua run || true; fi ;;
        7) sh tools/clean.sh || true ;;
        8) sh server/uninstall.sh || true ;;
        9) if need_luajit; then "$LUAJIT_BIN" tests/smoke.lua || true; fi ;;
    esac
}

# menu_pause -- wait for Enter; returns 1 when the user typed q at the
# pause, so callers quit the menu instead of looping back into it
# (a q pressed while an action ran must not be silently swallowed).
menu_pause() {
    printf '\nPress Enter to return to the menu...' >&2
    _pause=""
    IFS= read -r _pause || _pause=""
    case "$_pause" in
        q|Q) return 1 ;;
    esac
    return 0
}

# ------------------------------------------------- numbered menu (fallback)
# Used whenever there is no terminal to draw on (pipes, tests, LP_MENU=
# numbers): read a whole line, dispatch, pause, loop.
numbered_menu() {
    _PAD=""
    _status_cache=""
    while :; do
        menu_header
        say "What do you want to do?"
        _i=1
        while [ "$_i" -le 9 ]; do
            printf '  %s  %s\n' "$_i" "$(item_label "$_i")"
            _i=$((_i+1))
        done
        say "  0  Quit"
        printf 'Choice: ' >&2
        _choice=""
        IFS= read -r _choice || _choice=""
        case "$_choice" in
            0|q|Q|"")
                say "Bye."
                return 0
                ;;
            1|2|3|4|5|6|7|8|9)
                run_action "$_choice"
                _status_cache=""
                if ! menu_pause; then say "Bye."; return 0; fi
                ;;
            s|S)
                run_action 9
                _status_cache=""
                if ! menu_pause; then say "Bye."; return 0; fi
                ;;
            *)
                say "Unknown choice '$_choice' -- enter a number from the menu, or 0 to quit."
                ;;
        esac
    done
}

# --------------------------------------------------- arrow-key menu (tty)
# Full-screen menu on the terminal's alternate screen (like nano or
# less): the menu never enters the scrollback, and leaving it restores
# the shell screen exactly as it was. Menu actions run cooked-mode
# inside the same buffer (see _arrow_cooked), so there is no flip to
# the shell screen and back. Keys are read one byte at a time with
# dd(1) (so an arrow key's three bytes are never swallowed together)
# under a cooked-down stty mode: no echo, no canonical line editing,
# but ISIG left on so Ctrl-C still interrupts. Quitting, Ctrl-C and
# EOF leave the alternate screen, show the cursor and restore the
# saved termios.
_saved_term=""
_term_restore() {
    if [ -n "${_saved_term:-}" ]; then
        stty "$_saved_term" >/dev/null 2>&1 || true
    fi
}

# _arrow_exit -- show the cursor, leave the alternate screen, restore
# the termios. Runs from the traps so Ctrl-C cannot strand the user in
# a hidden-cursor alternate screen; harmless to run twice.
_arrow_exit() {
    printf '\033[?25h\033[?1049l'
    _term_restore
}

_arrow_setup() {
    _saved_term=$(stty -g 2>/dev/null) || return 1
    trap '_arrow_exit; exit 130' INT TERM
    trap '_arrow_exit' EXIT
    if ! stty -echo -icanon isig min 1 time 0 2>/dev/null; then
        _term_restore
        trap - EXIT INT TERM
        return 1
    fi
    printf '\033[?1049h\033[?25l'
}

_arrow_teardown() {
    _arrow_exit
    trap - EXIT INT TERM
}

# _arrow_cooked -- cooked mode for running an action WITHOUT leaving
# the alternate screen: prompts and output scroll inside the menu
# buffer instead of flipping to the shell screen and back (and are
# gone with the buffer on exit -- they never enter the scrollback).
# INT/TERM get a no-op trap while an action runs, so Ctrl-C aborts
# just the action (or the server) and returns to the pause/menu; the
# EXIT trap stays armed so a dying script still leaves the screen
# cleanly.
_arrow_cooked() {
    trap ':' INT TERM
    printf '\033[?25h'
    _term_restore
    # The frame ends without a trailing newline (scroll guard on the
    # last row), so the first action prompt would glue onto the footer
    # line; start the action output on a fresh line.
    printf '\n'
}

# _arrow_raw -- back to keypress mode after an action (the alternate
# screen was never left): re-arm the traps, hide the cursor; the
# caller repaints the menu with CLEAR=1 over the action's output.
_arrow_raw() {
    trap '_arrow_exit; exit 130' INT TERM
    trap '_arrow_exit' EXIT
    stty -echo -icanon isig min 1 time 0 2>/dev/null || return 1
    printf '\033[?25l'
}

_read_byte() { # echoes a decimal byte value; empty on EOF/timeout
    dd bs=1 count=1 2>/dev/null | od -An -tu1 2>/dev/null | tr -d ' \n'
}

# read_key -- echoes: up | down | enter | quit | digitN | other
read_key() {
    # Timed first read (0.3s): an empty result means "no key yet", not
    # EOF -- arrow_menu loops on 'again' so it can notice a terminal
    # resize while idle. (menu() only calls us with a tty on stdin; a
    # hangup arrives as SIGHUP, which the EXIT trap already handles.)
    stty min 0 time 3 2>/dev/null || true
    _b1=$(_read_byte)
    stty min 1 time 0 2>/dev/null || true
    if [ -z "$_b1" ]; then printf 'again'; return; fi
    case "$_b1" in
        27) # ESC: an arrow key sends ESC [ A/B right behind it; a lone
            # Esc gets a 0.3s VTIME peek so it quits instead of hanging
            stty min 0 time 3 2>/dev/null || true
            _b2=$(_read_byte)
            stty min 1 time 0 2>/dev/null || true
            if [ -z "$_b2" ]; then printf 'quit'; return; fi
            if [ "$_b2" = "91" ]; then
                _b3=$(_read_byte)
                case "$_b3" in
                    65) printf 'up' ;;
                    66) printf 'down' ;;
                    *) printf 'other' ;;
                esac
            else
                printf 'quit'
            fi
            ;;
        13|10) printf 'enter' ;;
        106) printf 'down' ;;   # j
        107) printf 'up' ;;     # k
        113|81) printf 'quit' ;; # q Q
        4) printf 'quit' ;;      # Ctrl-D
        48|49|50|51|52|53|54|55|56|57) printf 'digit:%s' "$((_b1 - 48))" ;;
        *) printf 'other' ;;
    esac
}

# _cur_size -- set _cs_rows/_cs_cols from stty size (0 when unknown:
# stdin not a tty or stty failed).
_cur_size() {
    _cs_rows=0; _cs_cols=0
    if [ -t 0 ]; then
        set -- $(stty size 2>/dev/null)
        case "${1:-}" in ''|*[!0-9]*) ;; *) _cs_rows=$1 ;; esac
        case "${2:-}" in ''|*[!0-9]*) ;; *) _cs_cols=$2 ;; esac
    fi
}

# _too_small_now -- true (0) when the terminal is known to be below
# the arrow-menu minimums; an unknown size (0) counts as big enough,
# matching the startup gate in menu().
_too_small_now() {
    _cur_size
    if [ "$_cs_cols" -gt 0 ] && [ "$_cs_cols" -lt "$_MIN_COLS" ]; then return 0; fi
    if [ "$_cs_rows" -gt 0 ] && [ "$_cs_rows" -lt "$_MIN_ROWS" ]; then return 0; fi
    return 1
}

# _fallback_numbers -- leave the alternate screen and continue in the
# numbered menu (when a resize shrinks the terminal below the
# minimums; numbered_menu says Bye itself).
_fallback_numbers() {
    _arrow_teardown
    say "Terminal too small for the arrow menu (needs at least ${_MIN_COLS}x${_MIN_ROWS}) -- switching to the numbered menu."
    numbered_menu
}

render_menu() { # render_menu SELECTED [CLEAR]
    # The whole block is centered in the terminal: horizontally by
    # _PAD spaces (terminal width vs block width), vertically by blank
    # lines on top. Steady-state redraws home the cursor and paint
    # over the same lines/layout (no clear, no flicker); a full clear
    # happens on the first paint, after actions, and after a resize.
    # Every painted line ends with ESC[K and the frame ends with ESC[J
    # and NO trailing newline (on the last row a trailing newline would
    # scroll the whole frame up one line): a resize can leave the
    # emulator's reflowed buffer displaced, and bare newlines never
    # erase the stale frame remnants that leaves above/below the frame.
    _selarg=$1; _cleararg="${2:-}"
    _cur_size
    _rows=$_cs_rows; _cols=$_cs_cols
    _BIGART=0
    if [ "$_cols" -ge 106 ] && [ "$_rows" -ge 27 ]; then _BIGART=1; fi
    if [ "$_BIGART" = "1" ]; then _blockw=106; _blockh=26; else _blockw=72; _blockh=22; fi
    _PAD=""
    if [ "$_cols" -gt "$_blockw" ]; then
        _n=$(( (_cols - _blockw) / 2 ))
        while [ "$_n" -gt 0 ]; do _PAD="$_PAD "; _n=$((_n - 1)); done
    fi
    if [ "$_cleararg" = "1" ] || [ "$_paint_cols" != "$_cols" ] || [ "$_paint_rows" != "$_rows" ]; then
        printf '\033[H\033[2J'
    else
        printf '\033[H'
    fi
    _n=0
    if [ "$_rows" -gt "$_blockh" ]; then _n=$(( (_rows - _blockh) / 2 )); fi
    while [ "$_n" -gt 0 ]; do printf '\033[K\n'; _n=$((_n - 1)); done
    print_art
    _erase_eol=1; menu_status_lines; _erase_eol=0
    printf '%s\033[K\n' "$_PAD"
    printf '%s  What do you want to do?\033[K\n' "$_PAD"
    _i=1
    while [ "$_i" -le 9 ]; do
        if [ "$_i" = "$_selarg" ]; then
            if [ "$_COLOR" = "1" ]; then
                printf '%s  \033[7m> %s\033[0m\033[K\n' "$_PAD" "$(item_label "$_i")"
            else
                printf '%s  > %s\033[K\n' "$_PAD" "$(item_label "$_i")"
            fi
        else
            printf '%s    %s\033[K\n' "$_PAD" "$(item_label "$_i")"
        fi
        _i=$((_i + 1))
    done
    printf '%s\033[K\n' "$_PAD"
    printf '%s  Up/Down or j/k: move    Enter: select    q/Esc: quit\033[J' "$_PAD"
    _paint_cols=$_cols; _paint_rows=$_rows
}

arrow_menu() {
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
        _COLOR=1
    else
        _COLOR=0
    fi
    _arrow_setup || return 1
    _sel=1
    _status_cache=""
    _paint_cols=""; _paint_rows=""
    render_menu "$_sel" 1
    while :; do
        _key=$(read_key)
        if [ "$_key" = "again" ]; then
            # Idle timeout (read_key polls every 0.3s): if the terminal
            # shrank below the minimums, continue in the numbered
            # menu; if it merely changed size, repaint the centered
            # block for the new size -- render_menu clears on a size
            # change, since the emulator reflowed the buffer.
            if _too_small_now; then
                _fallback_numbers
                return 0
            fi
            if [ "$_cs_cols" != "$_paint_cols" ] || [ "$_cs_rows" != "$_paint_rows" ]; then
                render_menu "$_sel" 1
            fi
            continue
        fi
        case "$_key" in
            up)
                if [ "$_sel" -le 1 ]; then _sel=9; else _sel=$((_sel-1)); fi
                ;;
            down)
                if [ "$_sel" -ge 9 ]; then _sel=1; else _sel=$((_sel+1)); fi
                ;;
            enter|digit:*)
                if [ "${_key#digit:}" != "$_key" ]; then
                    _sel=${_key#digit:}
                    if [ "$_sel" = "0" ]; then break; fi
                fi
                _arrow_cooked
                run_action "$_sel" || true
                if ! menu_pause; then break; fi
                _status_cache=""
                _arrow_raw || break
                render_menu "$_sel" 1
                continue
                ;;
            quit) break ;;
            *) ;;
        esac
        if _too_small_now; then
            _fallback_numbers
            return 0
        fi
        render_menu "$_sel"
    done
    _arrow_teardown
    say "Bye."
    return 0
}

menu() {
    _tty_ok=0
    if [ -t 0 ] && [ -t 1 ] && command -v stty >/dev/null 2>&1 \
        && command -v dd >/dev/null 2>&1 && command -v od >/dev/null 2>&1 \
        && command -v sed >/dev/null 2>&1 && command -v tr >/dev/null 2>&1; then
        _tty_ok=1
    fi
    # Too small for even the compact banner (below _MIN_COLS x
    # _MIN_ROWS): painted lines would wrap and the in-place repaint
    # smear. Unknown size (0) keeps the old behaviour -- arrows.
    _too_small=0
    if [ "$_tty_ok" = "1" ]; then
        set -- $(stty size 2>/dev/null)
        case "${2:-}" in ''|*[!0-9]*) ;; *) if [ "$2" -lt "$_MIN_COLS" ]; then _too_small=1; fi ;; esac
        case "${1:-}" in ''|*[!0-9]*) ;; *) if [ "$1" -lt "$_MIN_ROWS" ]; then _too_small=1; fi ;; esac
    fi
    case "${LP_MENU:-auto}" in
        numbers|number|num) numbered_menu ;;
        arrows|arrow)
            if [ "$_tty_ok" = "1" ] && [ "$_too_small" = "0" ]; then
                arrow_menu || numbered_menu
            elif [ "$_too_small" = "1" ]; then
                say "Terminal too small for the arrow menu (needs at least ${_MIN_COLS}x${_MIN_ROWS}) -- using the numbered menu."
                numbered_menu
            else
                say "Arrow menu needs a terminal -- using the numbered menu."
                numbered_menu
            fi
            ;;
        *)
            if [ "$_tty_ok" = "1" ] && [ "$_too_small" = "0" ] && [ "${TERM:-dumb}" != "dumb" ]; then
                arrow_menu || numbered_menu
            else
                numbered_menu
            fi
            ;;
    esac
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
