#!/bin/sh
# Build the Windows module (ox.dll) on Linux or macOS with MinGW-w64: the
# counterpart of build-windows.bat, for machines with no Windows toolchain.
# Run from anywhere; it builds next to itself. Usage as a build command:
#   luajit tools/luaprotect.lua app.lua ... --native-cc "sh native/build-windows.sh"
set -e
cd "$(dirname "$0")"

# Optional offline lease: set EXPIRES to a unix time to make the DLL refuse
# to derive the payload key after that moment, e.g. EXPIRES=1893456000
EXPIRES=${EXPIRES:-0}

# --native-vm may arrive as an argument as well as in the environment: the
# builder's --native-cc rule tells a caller to add -DOX_VM to the command, and
# the positional list below is rewritten (`set --`), so read "$@" first.
# The flag may also arrive as an argument (the builder's --native-cc rule asks
# for it: `--native-cc "sh native/build-windows.sh -DOX_VM"`), and the
# positional list below is rewritten, so read it off "$@" before that.
for _arg in "$@"; do
    case $_arg in
        -DOX_VM | /DOX_VM) OX_VM=1 ;;
    esac
done

# Test entry points (ox_test_*, ox_selftest_*) are compiled out unless -DOX_TEST
# is passed, and this script builds the module that ships: refuse the flag
# instead of quietly honouring it. tests/native.lua compiles its own module.
if [ -n "${OX_TEST:-}" ]; then
    echo "error: OX_TEST is set, but this script builds the shipped module." >&2
    echo "       Unset it: the test entry points hand a caller the module's key." >&2
    exit 1
fi

# Export names (--native-names): OX_NAMES=1 compiles the module against
# ox_names.h, so a byte scan of the DLL finds lp<hex> instead of ox_open/ox_step.
# The header is drawn once and then reused: redrawing it on every run would
# describe a different module than the artifact that was built beside it (the
# builder passes the same file to --native-names-from). Delete it, or set
# OX_NAMES=new, to draw a fresh map -- then rebuild the artifact in the same run.
#
# The define travels as a positional parameter rather than a variable spliced
# into the compile line: `"$@"` expands one word per entry, so the flag is
# neither re-split nor quoted into an empty argument when names are off.
set -- -DOX_BUILD_EXPIRES="$EXPIRES"
if [ -n "${OX_NAMES:-}" ]; then
    if [ ! -f ox_names.h ] || [ "${OX_NAMES}" = "new" ]; then
        "$LUAJIT" ../tools/native.lua names --out ox_names.h
    fi
    set -- -DOX_HAS_NAMES "$@"
    echo "export names: ox_names.h"
fi

# --native-vm (Phase B): OX_VM=1 compiles the module with the oxvm programs --
# the seal compare, the frame decision and the lease decision run in the machine
# instead of C branches. The macro is passed so that a missing ox_vm.inc is a
# compile error here rather than a silent plain module; the header itself is
# (re)drawn below, once secret.key is known.
if [ -n "${OX_VM:-}" ]; then
    set -- -DOX_VM "$@"
    echo "native VM: on"
fi

LUAJIT=${LUAJIT:-luajit}
CC=${CC:-x86_64-w64-mingw32-gcc}
STRIP=${STRIP:-x86_64-w64-mingw32-strip}

if ! command -v "$LUAJIT" >/dev/null 2>&1; then
    echo "error: '$LUAJIT' not found on PATH (set LUAJIT=/path/to/luajit)" >&2
    exit 1
fi
if [ ! -f secret.key ]; then
    echo "no secret.key here: generating one. Signed builds (protect.sh)"
    echo "rotate this key per artifact and verify leases by signature alone;"
    echo "unsigned HMAC-only builds need it to equal the server secret."
    "$LUAJIT" ../tools/native.lua gen secret.key
fi
# Regenerated every time, like the .bat: the header is a deterministic
# function of the secret, so this cannot move a seal, and a secret.key
# swapped in from the server can never leave a stale header behind.
"$LUAJIT" ../tools/native.lua header secret.key ox_secret.h

# A literal table left next to ox.c is picked up by __has_include whatever
# secret drew it, and one drawn for another key decodes garbage: the module
# loads, ox_abi and ox_guard are fine, ox_hwid quietly reports the wrong bytes.
# Redraw it for this secret.key, or leave it absent -- the module then keeps its
# literals in .rodata. Same rule the Makefile applies.
if [ -f ox_literals.inc ]; then
    "$LUAJIT" ../tools/native.lua literals --out ox_literals.inc --src ox.c --key secret.key
fi

# --native-vm: the programs and this build's opcode alphabet, redrawn from
# secret.key like the literal table -- a header from another secret decodes to
# noise and every payload comes back "damaged", which is correct and invisible.
# With OX_VM unset the header is removed: a leftover one would be picked up by
# __has_include and compile a machine this build never asked for.
if [ -n "${OX_VM:-}" ]; then
    "$LUAJIT" ../tools/native.lua vm --out ox_vm.inc --key secret.key
else
    rm -f ox_vm.inc
fi

if ! command -v "$CC" >/dev/null 2>&1; then
    echo "error: no cross compiler '$CC' on PATH." >&2
    echo "Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64" >&2
    echo "macOS:         brew install mingw-w64" >&2
    echo "or point CC at your compiler:  CC=/path/to/gcc sh native/build-windows.sh" >&2
    exit 1
fi

# -static-libgcc keeps libgcc out of the imports: the artifact writes this DLL
# to %TEMP% and loads it there, and Windows looks for dependencies next to the
# DLL, not next to gcc. -ladvapi32 and -lbcrypt are kept for an older ox.c:
# this one resolves RegGetValueA and BCryptGenRandom by hash at run time, so
# neither name reaches the import table. -fno-ident and the rest drop the build-id note and the
# section that names the compiler, so a byte scan of the DLL says nothing
# about how it was built. Same line as build-windows.bat. -Wl,--dynamicbase,
# --nxcompat and --high-entropy-va are the PE hardening an MSVC build gets by
# default: ASLR (high entropy included, x64 only), DEP, and a stack that stays
# non-executable in the header. -Wno-multichar
# silences the known-benign warning from machine_id's firmware-table probe
# (it would otherwise spam every rebuild, and protect runs this often).
# --high-entropy-va needs binutils 2.31 or newer, and only the 64-bit PE target
# has it: i386pe ld rejects the option outright ("unrecognized option
# '--high-entropy-va'"), so the 32-bit line below takes --dynamicbase,--nxcompat
# alone -- high entropy addresses is a 64-bit concept anyway.
"$CC" -shared -O2 -fvisibility=hidden -static-libgcc -fno-ident -Wno-multichar \
    -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none \
    -Wl,--dynamicbase,--nxcompat,--high-entropy-va \
    "$@" -o ox.dll ox.c -ladvapi32 -lbcrypt

# Best effort, like the .bat (strip ... 2>nul): a missing strip must not fail
# a build whose DLL is already good.
command -v "$STRIP" >/dev/null 2>&1 && "$STRIP" --remove-section=.comment ox.dll 2>/dev/null || true

# Best-effort 32-bit twin (ox32.dll): most Windows LuaJITs are 32-bit and
# refuse the x64 DLL above outright, so when a 32-bit compiler is at hand
# the artifact embeds both and the loader picks by host bitness. Absence
# only warns -- never fail an x64 build over it.
CC32=${CC32:-}
if [ -z "$CC32" ] && command -v i686-w64-mingw32-gcc >/dev/null 2>&1; then
    CC32=i686-w64-mingw32-gcc
fi
if [ -z "$CC32" ]; then
    echo 'int ox_x86_probe;' > .ox32probe.c
    if "$CC" -m32 -shared -o .ox32probe.dll .ox32probe.c >/dev/null 2>&1; then
        CC32="$CC -m32"
    fi
    rm -f .ox32probe.c .ox32probe.dll
fi
if [ -n "$CC32" ]; then
    # Intentional word splitting: CC32 may be "<gcc> -m32".
    # ASLR + DEP only, no --high-entropy-va: measured on i686-w64-mingw32-gcc 14
    # with binutils 2.47, i386pe ld fails the whole link with "unrecognized
    # option '--high-entropy-va'" -- the 32-bit PE target has no such field.
    # shellcheck disable=SC2086
    if $CC32 -shared -O2 -fvisibility=hidden -static-libgcc -fno-ident -Wno-multichar -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none -Wl,--dynamicbase,--nxcompat "$@" -o ox32.dll ox.c -ladvapi32 -lbcrypt; then # nosemgrep: bash.lang.correctness.unquoted-variable-expansion-in-command -- intentional word splitting of $CC32, see the comment above (shellcheck SC2086 disabled too)
        _strip32=$(printf '%s' "$CC32" | cut -d' ' -f1)
        _strip32=${_strip32%gcc}strip
        command -v "$_strip32" >/dev/null 2>&1 && "$_strip32" --remove-section=.comment ox32.dll 2>/dev/null || true
        echo "built native/ox32.dll with MinGW (32-bit)"
    else
        rm -f ox32.dll
        echo "warning: 32-bit module build failed; artifacts will carry only the x64 module." >&2
    fi
else
    echo "warning: no 32-bit compiler (i686-w64-mingw32-gcc or $CC -m32) -- skipping ox32.dll;" >&2
    echo "  artifacts will not load in 32-bit LuaJIT hosts (most Windows LuaJITs)." >&2
fi

echo "built native/ox.dll with MinGW (cross)"
