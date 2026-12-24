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

LUAJIT=${LUAJIT:-luajit}
CC=${CC:-x86_64-w64-mingw32-gcc}
STRIP=${STRIP:-x86_64-w64-mingw32-strip}

if ! command -v "$LUAJIT" >/dev/null 2>&1; then
    echo "error: '$LUAJIT' not found on PATH (set LUAJIT=/path/to/luajit)" >&2
    exit 1
fi
if [ ! -f secret.key ]; then
    echo "no secret.key here: generating one. It must be the same key the"
    echo "activation server signs with, or every lease will be refused."
    "$LUAJIT" ../tools/native.lua gen secret.key
fi
# Regenerated every time, like the .bat: the header is a deterministic
# function of the secret, so this cannot move a seal, and a secret.key
# swapped in from the server can never leave a stale header behind.
"$LUAJIT" ../tools/native.lua header secret.key ox_secret.h

if ! command -v "$CC" >/dev/null 2>&1; then
    echo "error: no cross compiler '$CC' on PATH." >&2
    echo "Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64" >&2
    echo "macOS:         brew install mingw-w64" >&2
    echo "or point CC at your compiler:  CC=/path/to/gcc sh native/build-windows.sh" >&2
    exit 1
fi

# -static-libgcc keeps libgcc out of the imports: the artifact writes this DLL
# to %TEMP% and loads it there, and Windows looks for dependencies next to the
# DLL, not next to gcc. -fno-ident and the rest drop the build-id note and the
# section that names the compiler, so a byte scan of the DLL says nothing
# about how it was built. Same line as build-windows.bat.
"$CC" -shared -O2 -fvisibility=hidden -static-libgcc -fno-ident \
    -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none \
    -DOX_BUILD_EXPIRES="$EXPIRES" -o ox.dll ox.c -ladvapi32

# Best effort, like the .bat (strip ... 2>nul): a missing strip must not fail
# a build whose DLL is already good.
command -v "$STRIP" >/dev/null 2>&1 && "$STRIP" --remove-section=.comment ox.dll 2>/dev/null || true

echo "built native/ox.dll with MinGW (cross)"
