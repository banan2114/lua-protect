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
#   3. rebuild the native module (`make native-force`; Windows targets
#      -- a Windows host, or any host with --target windows, which the
#      menu's Protect action always passes -- go through
#      native/build-windows.sh for ox.dll + the ox32.dll twin; missing
#      MinGW-w64 cross compilers are installed with apt-get when run
#      as root on Debian/Ubuntu),
#   4. build the artifact with --activate-url/--activate-sign-key and copy
#      the module next to the output, where the artifact loading it expects
#      -- or, with --embed, pack the module INTO the output: one file to
#      ship, nothing beside it. Embed is the default on every platform;
#      answer no at its prompt (or pass --no-embed) for the sidecar module.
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
#   LP_URL      activation endpoint (default: ACTIVATION_URL from
#               server-data/config.env -- setup.sh saves the public
#               https URL there -- else http://127.0.0.1:<port>/activate).
#               A bare host[:port] is accepted: https:// is prepended
#               and /activate appended when missing.
#   LP_PRESET   fast|balanced|max (default: max; embed needs balanced|max)
#   LP_EMBED=1  pack the module into the output (single file; also the
#               --embed flag; default: on -- LP_EMBED=0/--no-embed keeps
#               the sidecar module beside the output)
#   LP_TARGET   host|windows (default: host -- build for this machine;
#               windows cross-builds the ox.dll+ox32.dll pair with
#               MinGW-w64 from any host; the menu's Protect action
#               always passes --target windows)
#   LP_SERVER_DATA  server data dir (default: server-data)
#   LP_ALLOW_INSECURE_HTTP=1
#               pass --allow-insecure-http to the builder: lets a plain
#               http activation URL off loopback through the https
#               check. Own network only -- the lease is a bearer
#               token; for anything facing the internet use a domain
#               with TLS (server setup). Also: --allow-insecure-http
#   LP_PDB=1    also build a debug map (--pdb) and upload it to the admin
#               API, so a crash report from the artifact can be read back to
#               source lines (docs/pdb.md). Off by default: without it the
#               build is byte-for-byte the build it always was and no map is
#               written. Needs a VM preset (balanced|max, not fast). The
#               upload needs ACTIVATION_ADMIN_TOKEN (the token the admin API
#               runs with) and LP_ADMIN_URL if the API is not on
#               http://127.0.0.1:8081. A failed upload is a warning, not a
#               failed build: the artifact is still the deliverable and the
#               map stays at <output>.pdb.json. Also: --pdb / --no-pdb
#   LP_ADMIN_URL  admin API base URL for the map upload
#               (default: http://127.0.0.1:8081)
#   LP_YES=1    never ask for confirmation (create server-data/, align
#               secrets, ...)
#
# Linux, macOS and Windows (run it from Git Bash or MSYS2's sh). Windows
# builds native/ox.dll through native/build-windows.sh; from a plain cmd
# prompt the same steps are docs/getting-started.md step 5.
set -eu

ORIG=$(pwd)
cd "$(dirname "$0")/.."
ROOT=$(pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
usage: sh tools/protect.sh [script.lua] [--yes] [--embed|--no-embed]
       [--target windows|host] [--allow-insecure-http] [--pdb|--no-pdb]

Asks for the script, activation URL and preset, sets the module secret
(fresh per-build for signed leases, aligned with server-data/ for
unsigned ones), rebuilds the native module and builds the protected
artifact. Without --embed the module (libox.so/libox.dylib/ox.dll) is
copied beside the output and must ship with it; with --embed (the
default everywhere; answer no or pass --no-embed for the sidecar) the
module is packed into the single output file. --target windows builds a
Windows artifact from any host: the MinGW-w64 cross compilers produce
ox.dll + ox32.dll and both are embedded together (the menu's Protect
action always passes it; missing cross compilers are installed with
apt-get when run as root on Debian/Ubuntu). Answers can be
preset with LP_INPUT, LP_OUTPUT, LP_URL, LP_PRESET, LP_EMBED,
LP_TARGET, LP_SERVER_DATA, LP_LUAJIT, LP_ALLOW_INSECURE_HTTP and
LP_YES=1; see the header. --pdb (or LP_PDB=1) also writes a debug map
(<output>.pdb.json) and uploads it to the admin API -- ACTIVATION_ADMIN_TOKEN
plus LP_ADMIN_URL if the API is not on http://127.0.0.1:8081; a failed
upload only warns, the artifact is still built. --allow-insecure-http lets
a plain http activation URL off loopback through the builder's https check
(own network only: the lease is a bearer token).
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
EMBED=0
EMBED_SET=""
ALLOW_INSECURE_HTTP=0
case "${LP_ALLOW_INSECURE_HTTP:-}" in
    1|true|yes|on|YES) ALLOW_INSECURE_HTTP=1 ;;
esac
case "${LP_EMBED:-}" in
    1|true|yes|on|YES) EMBED=1; EMBED_SET=1 ;;
    0|false|no|off|NO) EMBED=0; EMBED_SET=1 ;;
esac
PDB=0
case "${LP_PDB:-}" in
    1|true|yes|on|YES) PDB=1 ;;
    0|false|no|off|NO) PDB=0 ;;
    "") ;;
    *) die "LP_PDB must be 1 or 0 (got: $LP_PDB)" ;;
esac
ADMIN_URL=${LP_ADMIN_URL:-http://127.0.0.1:8081}
TARGET=${LP_TARGET:-}
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --yes) LP_YES=1 ;;
        --embed) EMBED=1; EMBED_SET=1 ;;
        --no-embed) EMBED=0; EMBED_SET=1 ;;
        --target)
            shift
            [ "$#" -gt 0 ] || die "--target needs a value: windows or host"
            TARGET=$1 ;;
        --target=*) TARGET=${1#--target=} ;;
        --allow-insecure-http) ALLOW_INSECURE_HTTP=1 ;;
        --pdb) PDB=1 ;;
        --no-pdb) PDB=0 ;;
        *) if [ -z "$POS1" ]; then POS1=$1; fi ;;
    esac
    shift
done
case "$TARGET" in
    ""|host|windows) ;;
    *) die "--target must be windows or host (got: $TARGET)" ;;
esac

# -------------------------------------------------------------------- OS
# Windows is the one-file direction: ox.dll, built by the builder through
# native/build-windows.sh (MinGW gcc on PATH, MSYS2/Git Bash), and embed
# on unless explicitly refused -- a stray DLL beside the artifact is the
# support question this script exists to not create.
IS_WINDOWS=0
OS=$(uname -s 2>/dev/null || printf 'unknown')
case "$OS" in
    MINGW*|MSYS*|CYGWIN*)
        IS_WINDOWS=1
        LIB=native/ox.dll
        NATIVE_CC="sh native/build-windows.sh"
        if [ -z "$EMBED_SET" ]; then EMBED=1; EMBED_SET=1; fi
        # build-windows.sh defaults to the cross-compiler name; in MSYS2
        # or Git Bash the compiler on PATH is usually plain gcc.
        if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 \
            && command -v gcc >/dev/null 2>&1; then
            CC=gcc
            export CC
        fi
        ;;
    Darwin) LIB=native/libox.dylib; NATIVE_CC="make native-force" ;;
    *) LIB=native/libox.so; NATIVE_CC="make native-force" ;;
esac

# ---------------------------------------------------------------- target
# --target windows cross-builds a Windows artifact from a POSIX host
# (the build VM produces artifacts for Windows machines): the MinGW-w64
# pair ox.dll + ox32.dll, embedded together so the loader can pick by
# bitness -- most Windows LuaJITs are 32-bit and refuse a lone x64 DLL.
# Without --target the host build above stands (libox.so here, ox.dll
# on Windows), and a Windows host builds Windows modules either way.
WINBUILD=$IS_WINDOWS
if [ "$TARGET" = "windows" ]; then
    WINBUILD=1
    LIB=native/ox.dll
    NATIVE_CC="sh native/build-windows.sh"
    if [ -z "$EMBED_SET" ]; then EMBED=1; EMBED_SET=1; fi
fi

# ------------------------------------------------------------------ tools
LUAJIT_BIN=${LP_LUAJIT:-${LUAJIT:-luajit}}
command -v "$LUAJIT_BIN" >/dev/null 2>&1 \
    || die "$LUAJIT_BIN not found -- install LuaJIT first (Linux: sudo apt install luajit; macOS: brew install luajit; Windows: MSYS2/Git Bash with luajit on PATH, or point LP_LUAJIT at your luajit.exe)"
# The Makefile and the builder's own rebuilds call plain `luajit` (via
# $(LUAJIT) and --native-cc "make native-force"); exporting the chosen
# binary keeps a non-PATH luajit working end to end instead of failing
# halfway through `make native-force` with command-not-found.
LUAJIT=$LUAJIT_BIN
export LUAJIT
# make/cc only drive the POSIX module build; a Windows build (host or
# --target windows) runs build-windows.sh, which names its own cross
# compiler, so make/cc are not required for it.
if [ "$WINBUILD" = "0" ]; then
    command -v make >/dev/null 2>&1 \
        || die "make not found -- install the build tools first (Linux: sudo apt install build-essential; macOS: xcode-select --install)"
    command -v cc >/dev/null 2>&1 \
        || die "no C compiler (cc) -- the native module must be rebuilt; install build-essential (Linux) or the Xcode command line tools (macOS: xcode-select --install)"
fi
[ -f tools/luaprotect.lua ] || die "tools/luaprotect.lua not found -- run this from a lua-protect checkout"
[ -f native/ox.c ] || die "native/ox.c not found -- run this from a lua-protect checkout"

# ------------------------------------------------------------------ input
INPUT=${LP_INPUT:-$POS1}
if [ -z "$INPUT" ]; then
    # Idiot-proof default: the obvious script in the directory this was
    # launched from wins the prompt (shown in brackets; Enter takes it)
    # -- app.lua, then main.lua, then the only root-level *.lua if there
    # is exactly one.
    _guess=""
    if [ -f "$ORIG/app.lua" ]; then _guess="app.lua"
    elif [ -f "$ORIG/main.lua" ]; then _guess="main.lua"
    else
        set -- "$ORIG"/*.lua
        if [ "$#" = "1" ] && [ -f "$1" ]; then _guess=$(basename "$1"); fi
    fi
    INPUT=$(ask "Lua script to protect" "$_guess")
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
    # Default: the public URL server/setup.sh saved into config.env when
    # it set this server up; loopback for a server that only exists on
    # this machine so far. Enter accepts it as shown.
    URL=$(cfg_value ACTIVATION_URL "$DATA/config.env")
    [ -n "$URL" ] || URL="http://127.0.0.1:$PORT/activate"
    URL=$(ask "Activation URL (the server's /activate endpoint)" "$URL")
fi
# Forgive the way people actually type it: stray spaces, a missing
# scheme, a trailing slash, or a bare host[:port] with no path at all.
URL=$(printf '%s' "$URL" | tr -d ' \t\r')
while :; do case "$URL" in */) URL=${URL%/} ;; *) break ;; esac; done
[ -n "$URL" ] || die "empty activation URL -- enter the server host (e.g. lic.example.com:9443); https:// is added for you"
case "$URL" in
    http://*|https://*) ;;
    //*) URL="https:$URL" ;;
    *) URL="https://$URL" ;;
esac
case "$URL" in
    *://*/*) ;;                # has a path: keep it (warned below if odd)
    *) URL="$URL/activate" ;;  # bare host[:port]: append the endpoint
esac
case "$URL" in
    *127.0.0.1*|*localhost*)
        say "note: $URL is loopback -- fine for a local test; customers need the public https URL. server/setup.sh saves it in config.env (ACTIVATION_URL) and this prompt defaults to it."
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

# Embed asked last (Windows already defaulted it on above, and --embed /
# LP_EMBED / --no-embed all count as already answered). Default is yes --
# one file to ship; no keeps the sidecar module some hosts need. Preset
# fast is source-only (there is no VM loader to unpack the module with),
# so there the answer is forced off instead of asked.
if [ -z "$EMBED_SET" ]; then
    if [ "$PRESET" = "fast" ]; then
        EMBED=0
        say "note: preset fast is source-only -- building without embed (the module stays a separate file)."
    else
        _e=$(ask "Pack the module into the single output file (embed)?" "y")
        case "$_e" in
            y|Y|yes|YES) EMBED=1 ;;
            *) EMBED=0 ;;
        esac
    fi
fi
# A debug map describes VM prototypes; a source-only build has none, so ask
# for the preset that can produce it before the module rebuild starts.
if [ "$PDB" = "1" ] && [ "$PRESET" = "fast" ]; then
    die "--pdb needs a VM build: use preset balanced or max (fast is source-only, there are no VM prototypes to map)"
fi
if [ "$EMBED" = "1" ] && [ "$PRESET" = "fast" ]; then
    die "--embed needs VM mode: use preset balanced or max (fast is source-only, there is no VM loader to unpack the module with)"
fi

# ------------------------------------------------------------ secret mode
# Signed build (server-data/signer.key present): leases are verified by
# their Ed25519 signature alone -- the public key is compiled into the
# module, the private key never leaves the server -- so the module
# secret does NOT have to be the server's. Mint a fresh random one per
# artifact instead: reversing one build's secret out of its DLL then
# teaches nothing about any other build (when the secret was shared,
# one extraction unlocked every artifact the server had ever activated,
# because the mock-the-native shortcut only needs this build's secret
# swapped for its own constants). The module rebuild below embeds the
# new secret; artifacts built earlier keep the secret baked into their
# own embedded module and keep verifying exactly as before.
#
# Unsigned build (no signer.key): leases are HMAC-only, minted with the
# server secret, so the module secret still has to match it. When they
# differ every lease is refused by the module ("damaged payload"), so
# better to notice here, loudly, than on a customer's machine. Copying
# means existing artifacts built around the old module stop opening --
# that is the trade, stated before doing it.
if [ -f "$DATA/signer.key" ]; then
    "$LUAJIT_BIN" tools/native.lua gen native/secret.key --force 2>/dev/null \
        || die "could not generate the per-build module secret (native/secret.key)"
    chmod 600 native/secret.key 2>/dev/null || true
    say "note: signed leases -- this build gets a fresh per-build module secret (not the server secret)."
else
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
fi

# ------------------------------------------------------------------- build
OUTDIR=$(dirname "$OUTPUT")
mkdir -p "$OUTDIR"

# ensure_windows_modules -- build ox.dll (+ the ox32.dll twin) through
# native/build-windows.sh. On a fresh build VM the MinGW-w64 cross
# compilers are simply absent; when apt-get is at hand and we run as
# root, install them instead of dying -- the Protect action is the
# no-experience path and must not turn into a package hunt. An explicit
# --target windows build insists on the twin, embed or not: a
# 64-bit-only artifact is dead on arrival in the 32-bit LuaJIT hosts
# most Windows users have, which is the exact trap that opened this
# feature. The plain Windows-host flow keeps warning-and-continuing as
# before.
ensure_windows_modules() {
    say "Building the Windows module (native/build-windows.sh)..."
    sh native/build-windows.sh || true
    if [ ! -f native/ox.dll ] || { [ "$TARGET" = "windows" ] && [ "$EMBED" = "1" ] && [ ! -f native/ox32.dll ]; }; then
        if command -v apt-get >/dev/null 2>&1 && [ "$(id -u 2>/dev/null || echo 1)" = "0" ]; then
            say "MinGW-w64 cross compilers missing -- installing them (apt-get, one time only)..."
            apt-get update -qq || true
            apt-get install -y -qq gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 || true
            sh native/build-windows.sh || true
        fi
    fi
    [ -f native/ox.dll ] || die "Windows module build failed (native/build-windows.sh) -- see its output above. Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64 gcc-mingw-w64-i686; macOS: brew install mingw-w64"
    if [ "$TARGET" = "windows" ] && [ ! -f native/ox32.dll ]; then
        die "no 32-bit Windows module (native/ox32.dll) -- a 64-bit-only artifact will not load in 32-bit LuaJIT hosts (most Windows LuaJITs). Install a 32-bit MinGW gcc and re-run: Debian/Ubuntu (as root): apt install gcc-mingw-w64-i686; macOS: brew install mingw-w64"
    fi
}

if [ "$WINBUILD" = "1" ]; then
    ensure_windows_modules
else
    say "Building the native module (make native-force)..."
    make native-force LUAJIT="$LUAJIT_BIN"
fi

say "Protecting $INPUT -> $OUTPUT (preset $PRESET, activation $URL)..."
set -- "$LUAJIT_BIN" tools/luaprotect.lua "$INPUT" -o "$OUTPUT" \
    --preset "$PRESET" \
    --native-lib "$LIB" \
    --native-secret native/secret.key \
    --native-cc "$NATIVE_CC" \
    --activate-url "$URL" \
    --quiet
# ^ --quiet: this script already narrates the steps that matter above
# and below (build, embed, done); luaprotect's summary block (seed,
# decoys, build mark, ...) is developer telemetry that buries them.
# Real errors still print and exit nonzero.
if [ "$EMBED" = "1" ]; then
    set -- "$@" --native-embed
fi
# Windows dual-bitness pair: when the 32-bit twin was built, carry it too --
# the loader picks by host bitness (most Windows LuaJITs are 32-bit and refuse
# an x64 DLL outright, which used to look like a dead artifact). An embed
# build packs both into the file; a sidecar build ships both next to it.
if [ "$WINBUILD" = "1" ]; then
    if [ -f native/ox32.dll ]; then
        set -- "$@" --native-lib32 native/ox32.dll
    elif [ "$EMBED" = "1" ]; then
        say "note: no 32-bit module (native/ox32.dll) -- this artifact will not load in 32-bit LuaJIT hosts (most Windows LuaJITs, GMod included). Install a 32-bit MinGW gcc (package gcc-mingw-w64-i686) and rebuild to embed both, or use --target windows on a machine with both cross compilers."
    else
        say "note: no 32-bit module (native/ox32.dll) ships next to the artifact -- 32-bit LuaJIT hosts (most Windows LuaJITs, GMod included) will refuse ox.dll. Install a 32-bit MinGW gcc (package gcc-mingw-w64-i686) and rebuild, or use --target windows on a machine with both cross compilers."
    fi
fi
if [ -f "$DATA/signer.key" ]; then
    set -- "$@" --activate-sign-key "$DATA/signer.key"
else
    say "note: $DATA/signer.key is missing -- building without signed leases (unsigned builds only)."
fi
if [ "$TARGET" = "windows" ] && [ "$IS_WINDOWS" = "0" ]; then
    # The cross-build caveats luaprotect would print (cannot load the
    # module here to check its ABI / activation gate), as one line.
    say "note: cross-built module -- this builder cannot load it to double-check the ABI and activation gate; run the artifact once on Windows before shipping."
fi
# Plain http off loopback: the builder refuses it without an explicit
# opt-in (the lease is a bearer token); LP_ALLOW_INSECURE_HTTP=1 /
# --allow-insecure-http is how a bare-IP server on your own network gets
# its artifact built.
if [ "$ALLOW_INSECURE_HTTP" = "1" ]; then
    set -- "$@" --allow-insecure-http
fi
# The map is a second output, never a field of the artifact: with --pdb the
# builder also writes <output>.pdb.json (docs/pdb.md).
if [ "$PDB" = "1" ]; then
    set -- "$@" --pdb
fi
"$@"

if [ "$EMBED" = "1" ]; then
    # One file to ship: the module travels inside the artifact (the loader
    # unpacks it at start; on Windows it lands in %TEMP% for the load).
    say "Module embedded in $OUTPUT -- no sidecar file to ship."
    _stale="$OUTDIR/$(basename "$LIB")"
    if [ -e "$_stale" ]; then
        rm -f "$_stale"
        say "Removed stale sidecar $_stale left by an earlier non-embed build."
    fi
    # Same for the 32-bit twin of a Windows pair (a one-file artifact carries
    # both; a stray ox32.dll beside it is the same kind of leftover).
    _stale32="$OUTDIR/ox32.dll"
    if [ "$WINBUILD" = "1" ] && [ -f "$_stale32" ]; then
        rm -f "$_stale32"
        say "Removed stale sidecar $_stale32 left by an earlier non-embed build."
    fi
else
    # The artifact loads the module from beside itself; leave the copy there
    # so the first run does not die with a loader error that reads like
    # tampering. A Windows build ships both bitnesses (the one-file build
    # embeds them; the sidecar layout keeps both).
    cp "$LIB" "$OUTDIR/"
    if [ "$WINBUILD" = "1" ] && [ -f native/ox32.dll ] && [ "$LIB" != "native/ox32.dll" ]; then
        cp native/ox32.dll "$OUTDIR/"
    fi
fi

# -------------------------------------------------------------- debug map
# The map is uploaded through the same admin plumbing the operator's other
# commands use (tools/activate.lua admin). Nothing here may fail the build:
# the artifact is the deliverable, the map is an aid for the next crash.
PDB_SUMMARY=""
if [ "$PDB" = "1" ]; then
    PDB_MAP="$OUTPUT.pdb.json"
    if [ ! -f "$PDB_MAP" ]; then
        say "WARNING: --pdb wrote no map at $PDB_MAP -- nothing to upload."
        PDB_SUMMARY="debug map: MISSING ($PDB_MAP was not written by the build)"
    elif [ -z "${ACTIVATION_ADMIN_TOKEN:-}" ]; then
        say "WARNING: no ACTIVATION_ADMIN_TOKEN -- the debug map was not uploaded."
        say "  the map is at $PDB_MAP; upload it with the API's token in the environment:"
        say "  ACTIVATION_ADMIN_TOKEN=... $LUAJIT_BIN tools/activate.lua admin --url $ADMIN_URL pdb-post --file $PDB_MAP"
        PDB_SUMMARY="debug map: NOT uploaded (no admin token) -- kept at $PDB_MAP"
    else
        say "Uploading the debug map to $ADMIN_URL ..."
        if _pdb_out=$("$LUAJIT_BIN" tools/activate.lua admin --url "$ADMIN_URL" \
                pdb-post --file "$PDB_MAP" 2>&1); then
            say "  $_pdb_out"
            PDB_SUMMARY="debug map: uploaded to $ADMIN_URL"
        else
            say "WARNING: the debug map upload failed -- the artifact is still built and shippable,"
            say "  but a crash report from it will not resolve to source lines."
            say "  $_pdb_out"
            say "  map kept at $PDB_MAP; retry: ACTIVATION_ADMIN_TOKEN=... $LUAJIT_BIN tools/activate.lua admin --url $ADMIN_URL pdb-post --file $PDB_MAP"
            PDB_SUMMARY="debug map: UPLOAD FAILED -- kept at $PDB_MAP"
        fi
    fi
fi

# ------------------------------------------------------------------ finish
say ""
say "Done: $OUTPUT"
if [ "$EMBED" = "1" ]; then
    say "  single file: the module is embedded -- ship this file alone"
elif [ "$WINBUILD" = "1" ] && [ -f native/ox32.dll ]; then
    say "  module copied beside it: $OUTDIR/$(basename "$LIB") + $OUTDIR/ox32.dll (ship both files)"
else
    say "  module copied beside it: $OUTDIR/$(basename "$LIB") (ship both files)"
fi
say "Run it with:  $LUAJIT_BIN $OUTPUT"
if [ -n "$PDB_SUMMARY" ]; then
    say "  $PDB_SUMMARY"
fi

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
