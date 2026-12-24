#!/bin/sh
# protect.sh -- the beginner path from a Lua script to a protected,
# activation-gated artifact, in a few questions:
#
#   sh tools/protect.sh app.lua
#
# It asks for the script, the activation URL and the preset, then does the
# four steps that used to be copy-pasted from the docs (and mis-copied):
#   1. make sure server-data/ exists (server.lua init when you say yes),
#   2. align native/secret.key with server-data/secret.key -- the server
#      can only mint leases for a module built with its secret,
#   3. rebuild the native module (`make native-force`),
#   4. build the artifact with --activate-url/--activate-sign-key and copy
#      the module next to the output, where the artifact loading it expects.
#
# Every answer can be preset from the environment, which also makes the
# script scriptable (and is how the test suite drives it):
#
#   LP_INPUT=app.lua LP_URL=https://lic.example.com/activate LP_YES=1 \
#       sh tools/protect.sh
#
#   LP_LUAJIT   luajit binary (default: luajit)
#   LP_INPUT    script to protect (or the first argument)
#   LP_OUTPUT   protected output (default: dist/<name>.protected.lua)
#   LP_URL      activation endpoint (default: http://127.0.0.1:<port>/activate
#               from server-data/config.env)
#   LP_PRESET   fast|balanced|max (default: max)
#   LP_SERVER_DATA  server data dir (default: server-data)
#   LP_YES=1    never ask for confirmation (create server-data/, align
#               secrets, ...)
#
# Linux and macOS. On Windows the same build is spelled out in
# docs/getting-started.md step 5 (native\build-windows.bat and friends).
set -eu

ORIG=$(pwd)
cd "$(dirname "$0")/.."
ROOT=$(pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
usage: sh tools/protect.sh [script.lua] [--yes]

Asks for the script, activation URL and preset, aligns the module secret
with server-data/, rebuilds the native module and builds the protected
artifact next to a copy of the module. Answers can be preset with
LP_INPUT, LP_OUTPUT, LP_URL, LP_PRESET, LP_SERVER_DATA, LP_LUAJIT and
LP_YES=1; see the header of this file.
EOF
}

# ask "Prompt" "default": prompt on stderr, answer on stdout (so a caller
# can capture it with $(...) while a human still sees the question). With
# LP_YES=1 a question that has a default is not asked at all -- that is
# what makes `LP_YES=1 sh tools/protect.sh app.lua` a one-command local
# build instead of a script that waits on a closed stdin.
ask() {
    if [ "${LP_YES:-}" = "1" ] && [ -n "${2:-}" ]; then
        printf '%s\n' "$2"
        return 0
    fi
    if [ -n "${2:-}" ]; then
        printf '%s [%s]: ' "$1" "$2" >&2
    else
        printf '%s: ' "$1" >&2
    fi
    _ans=""
    IFS= read -r _ans || _ans=""
    if [ -z "$_ans" ]; then _ans=${2:-}; fi
    printf '%s' "$_ans"
}

confirm() { # confirm "Question" -- LP_YES=1 answers for you
    if [ "${LP_YES:-}" = "1" ]; then return 0; fi
    printf '%s [Y/n]: ' "$1" >&2
    _ans=""
    IFS= read -r _ans || _ans=""
    case "$_ans" in
        y|Y|yes|YES|"") return 0 ;;
        *) return 1 ;;
    esac
}

cfg_value() { # cfg_value KEY FILE -- first KEY=value, or empty
    sed -n "s/^$1=//p" "$2" 2>/dev/null | head -n 1
}

# ------------------------------------------------------------------- args
POS1=""
for _a in "$@"; do
    case "$_a" in
        -h|--help) usage; exit 0 ;;
        --yes) LP_YES=1 ;;
        *) if [ -z "$POS1" ]; then POS1=$_a; fi ;;
    esac
done

# -------------------------------------------------------------------- OS
OS=$(uname -s 2>/dev/null || printf 'unknown')
case "$OS" in
    MINGW*|MSYS*)
        die "this helper is for Linux/macOS; on Windows follow docs/getting-started.md step 5 (native\\build-windows.bat)"
        ;;
    Darwin) LIB=native/libox.dylib ;;
    *) LIB=native/libox.so ;;
esac

# ------------------------------------------------------------------ tools
LUAJIT_BIN=${LP_LUAJIT:-${LUAJIT:-luajit}}
command -v "$LUAJIT_BIN" >/dev/null 2>&1 \
    || die "$LUAJIT_BIN not found -- install LuaJIT first (Linux: sudo apt install luajit; macOS: brew install luajit)"
# The Makefile and the builder's own rebuilds call plain `luajit` (via
# $(LUAJIT) and --native-cc "make native-force"); exporting the chosen
# binary keeps a non-PATH luajit working end to end instead of failing
# halfway through `make native-force` with command-not-found.
LUAJIT=$LUAJIT_BIN
export LUAJIT
command -v make >/dev/null 2>&1 \
    || die "make not found -- install the build tools first (Linux: sudo apt install build-essential; macOS: xcode-select --install)"
command -v cc >/dev/null 2>&1 \
    || die "no C compiler (cc) -- the native module must be rebuilt; install build-essential (Linux) or the Xcode command line tools (macOS: xcode-select --install)"
[ -f tools/luaprotect.lua ] || die "tools/luaprotect.lua not found -- run this from a lua-protect checkout"
[ -f native/ox.c ] || die "native/ox.c not found -- run this from a lua-protect checkout"

# ------------------------------------------------------------------ input
INPUT=${LP_INPUT:-$POS1}
if [ -z "$INPUT" ]; then
    INPUT=$(ask "Lua script to protect (e.g. app.lua)" "")
fi
[ -n "$INPUT" ] || die "no script given (usage: sh tools/protect.sh app.lua)"
case "$INPUT" in
    /*) ;;
    *) if [ ! -f "$INPUT" ] && [ -f "$ORIG/$INPUT" ]; then INPUT="$ORIG/$INPUT"; fi ;;
esac
[ -f "$INPUT" ] || die "no such file: $INPUT"

# ------------------------------------------------------------- server data
DATA=${LP_SERVER_DATA:-server-data}
if [ ! -f "$DATA/config.env" ]; then
    say "No activation server data in $DATA/ yet."
    if confirm "Create it now (server.lua init: keys + config.env)?"; then
        "$LUAJIT_BIN" tools/server.lua init --dir "$DATA"
    else
        die "create it with: luajit tools/server.lua init --dir $DATA (or, on the server itself: sudo sh server/setup.sh), then run this script again"
    fi
fi
[ -f "$DATA/secret.key" ] \
    || die "$DATA/secret.key is missing -- fix the server data first: luajit tools/server.lua doctor --dir $DATA"
PORT=$(cfg_value ACTIVATION_PORT "$DATA/config.env")
[ -n "$PORT" ] || PORT=8080
APPROVE=$(cfg_value ACTIVATION_APPROVE "$DATA/config.env")

# -------------------------------------------------------------------- url
URL=${LP_URL:-}
if [ -z "$URL" ]; then
    URL=$(ask "Activation URL (the server's /activate endpoint)" "http://127.0.0.1:$PORT/activate")
fi
case "$URL" in
    http://*|https://*) ;;
    *) die "activation URL must start with http:// or https:// (got: $URL)" ;;
esac
case "$URL" in
    *127.0.0.1*|*localhost*)
        say "note: $URL is loopback -- right for a local test, but customers must reach the server, so use the https:// URL from server/setup.sh there."
        ;;
    */activate) ;;
    *) say "note: URL does not end in /activate -- keep it only if your proxy really serves the endpoint there." ;;
esac

# ----------------------------------------------------------------- preset
PRESET=${LP_PRESET:-}
if [ -z "$PRESET" ]; then
    PRESET=$(ask "Protection preset (fast|balanced|max)" "max")
fi
case "$PRESET" in
    fast|balanced|max) ;;
    *) die "preset must be fast, balanced or max (got: $PRESET)" ;;
esac

# ----------------------------------------------------------------- output
OUTPUT=${LP_OUTPUT:-}
if [ -z "$OUTPUT" ]; then
    _name=$(basename "$INPUT" .lua)
    OUTPUT=$(ask "Protected output" "dist/$_name.protected.lua")
fi
[ "$OUTPUT" != "$INPUT" ] || die "output would overwrite your source script -- pick a different name"

# ------------------------------------------------------------ secret align
# The module secret and the server secret are one key in two files. When
# they differ every lease the server mints is refused by the module
# ("damaged payload"), so better to notice here, loudly, than on a
# customer's machine. Copying means existing artifacts built around the
# old module stop opening -- that is the trade, stated before doing it.
_same_secret=0
if [ -f native/secret.key ] && command -v cmp >/dev/null 2>&1 \
    && cmp -s "$DATA/secret.key" native/secret.key; then
    _same_secret=1
fi
if [ "$_same_secret" = "0" ]; then
    if [ -f native/secret.key ]; then
        say "note: native/secret.key differs from $DATA/secret.key."
        say "  Artifacts already built around the old module will stop opening"
        say "  once the module is rebuilt with the server secret."
    else
        say "note: no native/secret.key yet -- the module must be built with the server secret."
    fi
    if confirm "Copy $DATA/secret.key to native/secret.key?"; then
        cp "$DATA/secret.key" native/secret.key
        chmod 600 native/secret.key 2>/dev/null || true
    else
        die "the module secret must match the server secret, or every lease fails; re-run and say yes, or copy the file by hand: cp $DATA/secret.key native/secret.key"
    fi
fi

# ------------------------------------------------------------------- build
OUTDIR=$(dirname "$OUTPUT")
mkdir -p "$OUTDIR"

say "Building the native module (make native-force)..."
make native-force LUAJIT="$LUAJIT_BIN"

say "Protecting $INPUT -> $OUTPUT (preset $PRESET, activation $URL)..."
set -- "$LUAJIT_BIN" tools/luaprotect.lua "$INPUT" -o "$OUTPUT" \
    --preset "$PRESET" \
    --native-lib "$LIB" \
    --native-secret native/secret.key \
    --native-cc "make native-force" \
    --activate-url "$URL"
if [ -f "$DATA/signer.key" ]; then
    set -- "$@" --activate-sign-key "$DATA/signer.key"
else
    say "note: $DATA/signer.key is missing -- building without signed leases (unsigned builds only)."
fi
"$@"

# The artifact loads the module from beside itself; leave the copy there so
# the first run does not die with a loader error that reads like tampering.
cp "$LIB" "$OUTDIR/"

# ------------------------------------------------------------------ finish
say ""
say "Done: $OUTPUT"
say "  module copied beside it: $OUTDIR/$(basename "$LIB")"
say "Run it with:  $LUAJIT_BIN $OUTPUT"

if [ "$APPROVE" = "approve" ]; then
    say ""
    say "Approval mode is on: the first run on a new machine stops as pending."
    say "  see who is waiting:  $LUAJIT_BIN tools/server.lua status --dir $DATA"
    say "  let them in:         $LUAJIT_BIN tools/server.lua approve --hwid HEX"
    say "  timelimit instead:   $LUAJIT_BIN tools/server.lua approve --hwid HEX --days 30"
fi

case "$URL" in
    *127.0.0.1*|*localhost*)
        _health=$(printf '%s' "$URL" | sed 's|/activate$||')/health
        if command -v curl >/dev/null 2>&1 \
            && ! curl -fsS -m 2 "$_health" >/dev/null 2>&1; then
            say ""
            say "note: nothing answers $_health yet -- start the server with:"
            say "  $LUAJIT_BIN tools/server.lua run" 
        fi
        ;;
esac
