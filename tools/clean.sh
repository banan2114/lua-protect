#!/bin/sh
# clean.sh -- remove the generated garbage a working checkout collects:
# build outputs in dist/ and builds/, the compiled module and generated
# headers in native/, editor backups (*.save, *~, *.swp, ...), Python
# bytecode caches and stray logs. Everything it deletes is regenerated
# by the next build (protect.sh / make native) in seconds.
#
#   sh tools/clean.sh             # list, confirm, delete
#   sh tools/clean.sh --dry-run   # list only, delete nothing
#   sh tools/clean.sh --yes       # delete without asking (CLEAN_YES=1 too)
#   make clean ARGS=--dry-run
#
# Two things are never touched, by construction (nothing below nominates
# them as candidates):
#
#   * server-data/ -- the activation server's keys, config and store.
#     Deleting secret.key invalidates every built artifact and
#     subscription; the one exception is setup.sh's own temp file
#     (.caddy-gpg.key, left behind only if a setup run died mid-install).
#   * any file git tracks -- candidates are filtered through
#     `git ls-files` when inside a work tree, tracked ones are reported
#     and kept (examples/protected-app/dist/ is tracked on purpose).
#
# Unknown untracked files (your own app.lua, say) are not candidates
# either: this script removes shapes it recognises, not everything git
# has not seen. That is the difference from `git clean -fdx`, which
# would happily eat server-data/ -- do not run that here.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
usage: sh tools/clean.sh [--dry-run] [--yes]

Lists the generated files it would remove (dist/ and builds/ outputs,
native/ build products and generated headers, editor backups, bytecode
caches, stray logs), asks, then deletes them. --dry-run only lists.
server-data/ and tracked files are never touched. CLEAN_YES=1 is the
same as --yes.
EOF
}

DRY_RUN=0
YES=${CLEAN_YES:-}
for _a in "$@"; do
    case "$_a" in
        -h|--help) usage; exit 0 ;;
        --dry-run) DRY_RUN=1 ;;
        --yes) YES=1 ;;
        *) die "unknown argument '$_a' (see --help)" ;;
    esac
done

IN_GIT=0
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    IN_GIT=1
fi

LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT INT TERM

# add_candidate PATH -- queue PATH for deletion unless git tracks it.
add_candidate() {
    [ -e "$1" ] || return 0
    # Normalise ./x to x so git pathspec matching and the report agree.
    case "$1" in
        ./*) _f=${1#./} ;;
        *) _f=$1 ;;
    esac
    if [ "$IN_GIT" = "1" ] && git ls-files --error-unmatch -- "$_f" >/dev/null 2>&1; then
        say "  keep (tracked by git): $_f"
        return 0
    fi
    printf '%s\n' "$_f" >> "$LIST"
}

say "== cleaning generated files in $ROOT =="

# protect.sh / builder outputs, and the local build stash.
for _d in dist builds; do
    if [ -d "$_d" ]; then
        find "$_d" -type f | while IFS= read -r _f; do add_candidate "$_f"; done
    fi
done

# Editor backups and merge leftovers (app.lua.save is the classic one).
find . -maxdepth 2 -path ./.git -prune -o -type f \( \
    -name '*.save' -o -name '*~' -o -name '*.swp' -o -name '*.swo' \
    -o -name '*.orig' \) -print \
    | while IFS= read -r _f; do add_candidate "$_f"; done

# The compiled module and the headers a build regenerates next to ox.c.
for _f in libox.so libox.dylib libox.dll ox.so ox.dll \
    ox_secret.h ox_build.inc ox_rt.inc ox_payload.inc ox_num.inc \
    ox_names.h ox_marks.h ox_junk.h ox_hard.h ox_text.h; do
    add_candidate "native/$_f"
done

# Python bytecode from running the server/tests by hand.
find . -path ./.git -prune -o -type d -name __pycache__ -print \
    | while IFS= read -r _d; do
        find "$_d" -type f | while IFS= read -r _f; do add_candidate "$_f"; done
      done

# Stray logs at the root (server-data/*.log stays: that directory is not
# this script's to tidy, keys and all).
for _f in ./*.log; do
    [ -e "$_f" ] && add_candidate "$_f"
done

# setup.sh's download temp for Caddy's apt key; normally deleted by the
# script itself, left behind only by a killed run. The one file in
# server-data/ that is garbage by construction.
add_candidate "server-data/.caddy-gpg.key"

_count=$(wc -l < "$LIST" | tr -d ' ')
if [ "$_count" = "0" ]; then
    say "Nothing to clean -- no generated files found."
    say "(server-data/ and your own untracked sources are left alone either way.)"
    exit 0
fi

say "Would remove $_count file(s):"
sed 's|^|  |' "$LIST"
say ""
say "Never touched: server-data/ (keys, subscriptions), native/secret.key,"
say "tracked files, and untracked files these patterns do not recognise."

if [ "$DRY_RUN" = "1" ]; then
    say ""
    say "--dry-run: nothing deleted. Re-run without it (or with --yes) to clean."
    exit 0
fi

if [ "$YES" != "1" ]; then
    printf 'Remove these %s file(s)? [y/N]: ' "$_count" >&2
    _ans=""
    IFS= read -r _ans || _ans=""
    case "$_ans" in
        y|Y|yes|YES) ;;
        *) say "Aborted -- nothing was deleted."; exit 1 ;;
    esac
fi

while IFS= read -r _f; do
    rm -f "$_f"
done < "$LIST"

# Prune directories the deletion just emptied (rmdir refuses non-empty,
# so a kept tracked file still protects its directory).
rmdir dist builds 2>/dev/null || true
find . -path ./.git -prune -o -type d -name __pycache__ -empty -exec rmdir {} + 2>/dev/null || true

say "Removed $_count file(s). Rebuild any time with: sh tools/protect.sh <script>  or  make native"
