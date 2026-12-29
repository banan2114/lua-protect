#!/bin/sh
# Installed-package smoke: the rock this tree builds must install into a
# clean tree and protect a script from an empty directory outside the
# checkout. The checkout's own directory is on LuaJIT's default path, so a
# rock that is missing a module still "works" when the test runs from the
# repo root -- that is exactly how the package shipped broken. Everything
# below therefore happens outside the tree it was built from.
#
#   sh tests/installed-smoke.sh
#
# Needs: luajit, luarocks, and the rockspec in the repo root. Not part of
# `make test` (it performs a real luarocks install); CI runs it in the Linux
# job, and release.yml runs it for every tag before the archive is made.
set -eu

TOP=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/lp-installed-smoke.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
TREE="$WORK/tree"
EMPTY="$WORK/empty"
mkdir -p "$TREE" "$EMPTY"

rockspec=$(ls "$TOP"/lua-protect-*.rockspec) || exit 1

# `luarocks make` reads the module sources relative to the current directory.
cd "$TOP"

# A clean temp tree, not the host's: nothing this script does may read a
# module that happens to be installed globally.
luarocks --tree="$TREE" make "$rockspec" >"$WORK/install.log" 2>&1 || {
    echo "installed-smoke: luarocks install failed:" >&2
    tail -n 20 "$WORK/install.log" >&2
    exit 1
}
# `luarocks path` names the tree's module directory; eval it so the installed
# CLI finds the rock it just installed and nothing else.
eval "$(luarocks --tree="$TREE" path)"
PATH="$TREE/bin:$PATH"
export PATH

# The failure this guards against is silent inside the repo: prove we are out.
cd "$EMPTY"
test "$(pwd)" != "$TOP" || { echo "installed-smoke: still inside the checkout" >&2; exit 1; }
command -v luaprotect >/dev/null || { echo "installed-smoke: luaprotect is not on PATH" >&2; exit 1; }

luajit -v
luarocks --version | head -n 1
luaprotect --version

cat > tiny.lua <<'EOF'
local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print("installed-smoke", fib(10), 6 * 7)
EOF

for preset in fast balanced max; do
    luaprotect tiny.lua -o "tiny.$preset.lua" --preset "$preset" || {
        echo "installed-smoke: build failed for preset $preset" >&2
        exit 1
    }
    out=$(luajit "tiny.$preset.lua") || {
        echo "installed-smoke: artifact did not run for preset $preset" >&2
        exit 1
    }
    echo "$out"
    case "$out" in
        *installed-smoke*55*42*) ;;
        *) echo "installed-smoke: unexpected output for preset $preset: $out" >&2
           exit 1 ;;
    esac
    echo "ok: $preset"
done

echo "installed-smoke: ok"
