#!/bin/sh
# Roll back server/setup.sh: close down the activation server it opened and
# clean up after it -- the systemd unit, our marked block in the Caddyfile,
# that host's certificates in Caddy's storage and the firewall port.
#
#   sudo sh server/uninstall.sh
#
# Moving to another domain is the usual reason: re-running setup.sh on the
# new name patches the same server-data/, so the default rollback KEEPS
# $DATA (server-data/) on purpose -- the keys in it are the ones every
# already-built artifact and subscription was minted against. Two opt-in
# flags widen the cleanup, both behind their own confirmation:
#
#   --purge-data    also delete server-data/ entirely (secret.key included:
#                   existing builds stop activating, for good)
#   --purge-caddy   also remove the Caddy package, /etc/caddy, Caddy's
#                   certificate storage and the apt repository setup.sh
#                   added. Refused while the Caddyfile still serves anything
#                   but us (another site, an import, a snippet) -- move those
#                   first; the Debian package's untouched stock site is not
#                   such a thing. Caddy's plain-HTTP port is closed too: 80,
#                   or the custom http_port setup.sh chose when something
#                   else already owned :80.
#
# Our own markings go either way: the marked site block and the http_port
# option that exists for it. The firewall rule for the HTTP port is closed
# only with --purge-caddy.
#
# --yes skips the confirmations (the flags above still scope the damage).
# Re-running is safe: whatever is already gone is reported and skipped.
#
# Overrides for odd environments (containers, tests): SETUP_ETC=/etc is
# where the unit, Caddyfile and apt list live; SETUP_ASSUME_ROOT=1 skips
# the root check; UNINSTALL_DATA, UNINSTALL_CADDY_DATA and UNINSTALL_KEYRING
# point at the data dir, Caddy's storage root and the apt keyring file.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
ETC=${SETUP_ETC:-/etc}
DATA=${UNINSTALL_DATA:-$ROOT/server-data}
UNIT="$ETC/systemd/system/lua-protect-activate.service"
CADDYFILE="$ETC/caddy/Caddyfile"
APT_LIST="$ETC/apt/sources.list.d/caddy-stable.list"
KEYRING=${UNINSTALL_KEYRING:-/usr/share/keyrings/caddy-stable-archive-keyring.gpg}
CADDY_DATA=${UNINSTALL_CADDY_DATA:-/var/lib/caddy}

say() { printf '%s\n' "$*"; }
die() { say "ERROR: $*"; exit 1; }

# ask VAR "Prompt" "default value"
ask() {
    printf '%s [%s]: ' "$2" "$3"
    read -r "$1" || true
    eval "$1=\${$1:-\$3}"
}

# The HTTP port setup.sh gave Caddy lives in the Caddyfile's global options,
# and only the line this project wrote counts: the value inside our marked
# block ("added by"), or the one carrying our marker inside a global block
# the operator wrote ("managed by"). An unmanaged http_port is somebody
# else's and is not ours to close. Mirrors managed_http_port in setup.sh.
managed_http_port() { # managed_http_port FILE -- prints the value, or nothing
    [ -f "$1" ] || return 0
    awk '
        /^# lua-protect http_port \(added by/ {
            getline
            getline value
            if (value ~ /^[[:space:]]*http_port[[:space:]]+[0-9]+[[:space:]]*$/) {
                sub(/^[[:space:]]*http_port[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                print value
                exit
            }
        }
        /^# lua-protect http_port \(managed by/ {
            getline value
            if (value ~ /^[[:space:]]*http_port[[:space:]]+[0-9]+[[:space:]]*$/) {
                sub(/^[[:space:]]*http_port[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                print value
                exit
            }
        }
    ' "$1" 2>/dev/null
}

# Our http_port bits out of a Caddyfile on stdin: the marked line inside a
# global block the operator wrote ("managed by") and its marker, or the whole
# standalone block setup.sh added ("added by"). Trailing spaces and CRs are
# trimmed first: a Caddyfile edited on Windows is still the same file.
strip_managed_http_port() {
    awk '
        function trim(s) { sub(/[ \t\r]+$/, "", s); sub(/^[ \t]+/, "", s); return s }
        skip_next { skip_next = 0; next }
        /^# lua-protect http_port \(managed by/ { skip_next = 1; next }
        /^# lua-protect http_port \(added by/ { in_block = 1; next }
        in_block { if (trim($0) == "}") in_block = 0; next }
        { print }
    '
}

# Our marked site block out of a Caddyfile on stdin (the marker line, the
# indented directives and the closing brace).
strip_managed_site_block() {
    awk '
        /lua-protect activation/ { inb = 1; next }
        inb { if ($0 ~ /^\}/) inb = 0; next }
        { print }
    '
}

usage() {
    cat <<'EOF'
usage: sudo sh server/uninstall.sh [--purge-data] [--purge-caddy] [--yes]

Rolls back server/setup.sh: stops and removes the lua-protect-activate
service, deletes our marked site block and our http_port option from the
Caddyfile, removes that host's certificates from Caddy's storage and
closes its firewall port. server-data/ (keys, subscriptions) is kept
unless --purge-data is given; the Caddy package itself is kept unless
--purge-caddy is given (and nothing but us is served by this Caddyfile).
With --purge-caddy, Caddy's plain-HTTP port is closed as well -- 80, or the
custom http_port setup.sh wrote when :80 already belonged to something
else.
EOF
}

PURGE_DATA=0
PURGE_CADDY=0
YES=0
for _a in "$@"; do
    case "$_a" in
        -h|--help) usage; exit 0 ;;
        --purge-data) PURGE_DATA=1 ;;
        --purge-caddy) PURGE_CADDY=1 ;;
        --yes) YES=1 ;;
        *) die "unknown argument '$_a' (see --help)" ;;
    esac
done

say "== lua-protect activation server uninstall =="
if [ "$(id -u)" != "0" ] && [ -z "${SETUP_ASSUME_ROOT:-}" ]; then
    die "root (or sudo) is required: this script stops services and writes to /etc. Run it as: sudo sh server/uninstall.sh"
fi

# --------------------------------------------------------------- inventory
HAS_UNIT=0; [ -f "$UNIT" ] && HAS_UNIT=1
HAS_DATA=0; [ -d "$DATA" ] && HAS_DATA=1
HAS_CADDY=0; command -v caddy >/dev/null 2>&1 && HAS_CADDY=1
HAS_BLOCK=0; HOST=""; HTTPS_PORT=""
if [ -f "$CADDYFILE" ] && grep -q "lua-protect activation" "$CADDYFILE" 2>/dev/null; then
    HAS_BLOCK=1
    _site=$(awk '/lua-protect activation/{getline; print; exit}' "$CADDYFILE")
    HOST=$(printf '%s' "$_site" | sed -n 's|.*://\([^:/{ ]*\).*|\1|p')
    HTTPS_PORT=$(printf '%s' "$_site" | sed -n 's|.*://[^:/ ]*:\([0-9][0-9]*\).*|\1|p')
fi

# Read before anything is deleted: the block that carries the value is removed
# further down (a plain uninstall takes our http_port line with it), and the
# firewall section needs the answer.
HAS_HTTP_PORT=0
if [ -f "$CADDYFILE" ] && grep -q '^# lua-protect http_port' "$CADDYFILE" 2>/dev/null; then
    HAS_HTTP_PORT=1
fi
HTTP_PORT=80
_managed=$(managed_http_port "$CADDYFILE")
if [ -n "$_managed" ]; then
    _managed=$(printf '%s\n' "$_managed" | sed 's/^0*//')
    if [ -n "$_managed" ] && [ "${#_managed}" -le 5 ] &&
        [ "$_managed" -ge 1 ] && [ "$_managed" -le 65535 ]; then
        HTTP_PORT=$_managed
    fi
fi

say "Found:"
[ "$HAS_UNIT" = "1" ] && say "  systemd unit        $UNIT"
[ "$HAS_BLOCK" = "1" ] && say "  Caddy site block    $CADDYFILE (https://$HOST${HTTPS_PORT:+:$HTTPS_PORT})"
[ "$HAS_CADDY" = "1" ] && say "  Caddy               installed$( [ "$HAS_BLOCK" = "0" ] && printf ' (no block of ours in the Caddyfile)')"
[ "$HAS_DATA" = "1" ] && say "  server data         $DATA$( [ "$PURGE_DATA" = "0" ] && printf ' (kept unless --purge-data)')"
if [ "$HAS_HTTP_PORT" = "1" ]; then
    if [ "$HTTP_PORT" = "80" ]; then
        say "  Caddy http_port     ours ($HTTP_PORT)"
    else
        say "  Caddy http_port     $HTTP_PORT (ours, custom -- :80 belonged to something else)"
    fi
fi
if [ "$HAS_UNIT" = "0" ] && [ "$HAS_BLOCK" = "0" ] && [ "$HAS_DATA" = "0" ] && [ "$HAS_CADDY" = "0" ]; then
    say "  nothing lua-protect-owned"
fi

# What would actually be removed? Data and Caddy only count with their flag.
ACTIONABLE=0
[ "$HAS_UNIT" = "1" ] && ACTIONABLE=1
[ "$HAS_BLOCK" = "1" ] && ACTIONABLE=1
[ "$HAS_HTTP_PORT" = "1" ] && ACTIONABLE=1
[ "$PURGE_DATA" = "1" ] && [ "$HAS_DATA" = "1" ] && ACTIONABLE=1
[ "$PURGE_CADDY" = "1" ] && [ "$HAS_CADDY" = "1" ] && ACTIONABLE=1
if [ "$ACTIONABLE" = "0" ]; then
    if [ "$HAS_DATA" = "1" ] && [ "$PURGE_DATA" = "0" ]; then
        say ""
        say "Only server-data/ remains, and it is kept by default (it holds the"
        say "keys your existing builds activate against). Nothing else to roll back."
        say "Delete it explicitly with: sudo sh server/uninstall.sh --purge-data"
    else
        say ""
        say "Nothing to roll back -- already uninstalled, or setup.sh never ran here."
    fi
    exit 0
fi

# A marked block without its closing brace of its own would eat the next
# site on the way out (its '}' is the first one the delete range meets);
# refuse to guess where it ends. The block setup.sh writes is the site
# line, indented directives and '}': the scan below accepts exactly that
# shape (plus a few hand-added indented lines), and stops at the first
# non-indented line that is not the site line -- a new site starting
# before our '}' means the block was hand-broken.
if [ "$HAS_BLOCK" = "1" ]; then
    _close=$(awk '
        /lua-protect activation/ { m=NR; stage=1; next }
        m && NR>m {
            if (stage == 1) { stage=2; next }
            if ($0 ~ /^\}/) { print NR-m; exit }
            if ($0 ~ /^[^ \t#]/) { bad=1; exit }
            if (NR-m > 10) { bad=1; exit }
        }
        END { if (bad) exit 2 }
    ' "$CADDYFILE") || _close=""
    [ -n "$_close" ] || die "the lua-protect block in $CADDYFILE has no closing '}' of its own before the next site -- fix or remove it by hand, then re-run"
fi

# --purge-caddy removes the package under everything this Caddyfile serves, so
# it only makes sense when what is left is ours and nobody else's. That is a
# whitelist and not a hunt for other site blocks: with our markings taken out,
# the only lines that may remain are blank ones, comments, ONE leading global
# block (Caddy's options -- it goes with /etc/caddy) and the Debian package's
# untouched stock ":80" placeholder. Anything else -- another site block, a
# braceless address, an "import", a snippet, a second global block -- means this
# Caddy serves something we did not put there.
serves_more_than_us() { # 0 = something else is still served by $CADDYFILE
    [ -f "$CADDYFILE" ] || return 1
    _left="$CADDYFILE.lp-left.$$"
    # Look at the file as the uninstall will leave it: our block and our
    # http_port line taken out, everything else kept.
    strip_managed_site_block < "$CADDYFILE" | strip_managed_http_port > "$_left" ||
        { rm -f "$_left"; return 0; }
    if awk '
        function trim(s) { sub(/[ \t\r]+$/, "", s); sub(/^[ \t]+/, "", s); return s }

        state == "global" { if (trim($0) == "}") state = ""; next }
        state == "stock" {
            line = trim($0)
            if (line == "}") { if (body != 2) other = 1; state = ""; next }
            if (line == "root * /usr/share/caddy") { body++; next }
            if (line == "file_server") { body++; next }
            if (line == "" || line ~ /^#/) next
            other = 1
            next
        }

        {
            line = trim($0)
            if (line == "" || line ~ /^#/) next
            if (line == "{" && !content) { state = "global"; content = 1; next }
            if (line == ":80 {" && !stock_seen) {
                state = "stock"; stock_seen = 1; body = 0; content = 1; next
            }
            other = 1
        }
        END { exit(other ? 0 : 1) }
    ' "$_left"; then
        rm -f "$_left"
        return 0
    fi
    rm -f "$_left"
    return 1
}

if [ "$PURGE_CADDY" = "1" ] && serves_more_than_us; then
    say "ERROR: $CADDYFILE serves more than the lua-protect block:"
    strip_managed_site_block < "$CADDYFILE" | strip_managed_http_port |
        awk '{ line = $0; sub(/[ \t\r]+$/, "", line)
               sub(/^[ \t]+/, "", line)
               if (line == "" || line ~ /^#/) next
               print NR ": " $0 }' | sed 's/^/    /'
    say "Move or delete those first, or re-run without --purge-caddy to remove"
    say "only what lua-protect added."
    die "$CADDYFILE still serves something that is not ours"
fi

# ----------------------------------------------------------- confirmations
if [ "$YES" != "1" ]; then
    ask CONFIRM "Roll back the lua-protect activation server listed above?" "n"
    case "$CONFIRM" in
        y|Y|yes|YES) ;;
        *) say "Aborted -- nothing was changed."; exit 1 ;;
    esac
    if [ "$PURGE_CADDY" = "1" ]; then
        ask CONFIRM "Also REMOVE the Caddy package, /etc/caddy, its certificate storage and the apt repository?" "n"
        case "$CONFIRM" in
            y|Y|yes|YES) ;;
            *) say "Aborted -- nothing was changed."; exit 1 ;;
        esac
    fi
    if [ "$PURGE_DATA" = "1" ]; then
        ask CONFIRM "Also DELETE $DATA including secret.key? Existing builds and subscriptions stop working." "n"
        case "$CONFIRM" in
            y|Y|yes|YES) ;;
            *) say "Aborted -- nothing was changed."; exit 1 ;;
        esac
    fi
fi

# ----------------------------------------------------------------- service
if [ "$HAS_UNIT" = "1" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now lua-protect-activate >/dev/null 2>&1 \
            || systemctl stop lua-protect-activate >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT"
    say "Stopped and removed the lua-protect-activate service."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
elif [ -f "$DATA/config.env" ] && command -v pkill >/dev/null 2>&1; then
    # setup.sh without systemd runs both processes by hand (nohup); no unit
    # means nothing told us their pids, so stop them by their command lines.
    if pkill -TERM -f 'activate_server[.]py' 2>/dev/null; then
        say "Stopped a hand-started backend process (no systemd unit was found)."
    fi
    # The nohup path starts Caddy by hand too, with this very config file and
    # no unit. Guarded: a systemd caddy unit is systemd's to stop (a pkill
    # would just make it restart), and a Caddy serving another config file is
    # not ours.
    if [ -f "$CADDYFILE" ] &&
        ! { command -v systemctl >/dev/null 2>&1 && systemctl cat caddy >/dev/null 2>&1; } &&
        pkill -TERM -f "caddy run --config $CADDYFILE" 2>/dev/null; then
        say "Stopped the hand-started Caddy (caddy run --config $CADDYFILE)."
    fi
fi

# -------------------------------------------------------------- Caddy site
# Both of our markings go: the site block, and the http_port option that only
# exists for it (left behind it would move Caddy's HTTP listener for whatever
# is served next). One backup covers both edits.
if [ "$HAS_BLOCK" = "1" ] || [ "$HAS_HTTP_PORT" = "1" ]; then
    _bak="$CADDYFILE.bak-uninstall-$(date +%s)"
    cp "$CADDYFILE" "$_bak"
    _tmp="$CADDYFILE.uninstall-tmp"
    _edited=0
    if [ "$HAS_BLOCK" = "1" ]; then
        strip_managed_site_block < "$CADDYFILE" > "$_tmp"
        cat "$_tmp" > "$CADDYFILE"
        say "Removed the lua-protect site block from $CADDYFILE (backup: $_bak)."
        _edited=1
    fi
    if [ "$HAS_HTTP_PORT" = "1" ]; then
        strip_managed_http_port < "$CADDYFILE" > "$_tmp"
        cat "$_tmp" > "$CADDYFILE"
        say "Removed our http_port option from $CADDYFILE (backup: $_bak)."
        _edited=1
    fi
    rm -f "$_tmp"
    if [ "$_edited" = "1" ] && [ "$PURGE_CADDY" = "0" ] &&
        command -v systemctl >/dev/null 2>&1 && systemctl cat caddy >/dev/null 2>&1; then
        systemctl restart caddy >/dev/null 2>&1 \
            || say "WARNING: Caddy did not restart after the Caddyfile edit -- check: journalctl -u caddy -n 30 --no-pager"
    fi
fi

# ------------------------------------------------------------- certificates
# After the restart above Caddy has dropped the in-memory copy; the files
# here are what a later accidental re-add of the same host would resurrect.
if [ -n "$HOST" ]; then
    _certs="$CADDY_DATA/.local/share/caddy/certificates"
    for _d in "$_certs"/*/"$HOST"; do
        [ -e "$_d" ] || continue
        rm -rf "$_d"
        say "Deleted the certificates for $HOST ($_d)."
    done
fi

# ---------------------------------------------------------------- firewall
if command -v ufw >/dev/null 2>&1; then
    if [ -n "$HTTPS_PORT" ]; then
        ufw delete allow "$HTTPS_PORT/tcp" >/dev/null 2>&1 || true
        say "Firewall: port $HTTPS_PORT closed (if ufw is active)."
    fi
    if [ "$PURGE_CADDY" = "1" ]; then
        # 80 by default, but setup.sh may have moved Caddy's HTTP listener to
        # a port of its own when :80 belonged to something else -- closing 80
        # there would be closing someone else's port and leaving ours open.
        # The value was read out of the Caddyfile in the inventory, before any
        # edit: a plain uninstall removes our http_port line too, so a later
        # --purge-caddy can only fall back to 80 -- purge in the same run.
        ufw delete allow "$HTTP_PORT/tcp" >/dev/null 2>&1 || true
        say "Firewall: port $HTTP_PORT closed (if ufw is active)."
    fi
fi

# ------------------------------------------------------------------- Caddy
if [ "$PURGE_CADDY" = "1" ] && [ "$HAS_CADDY" = "1" ]; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get remove -y caddy >/dev/null 2>&1 \
            || die "apt-get could not remove caddy -- remove it by hand, then re-run this script to finish the cleanup"
        say "Removed the Caddy package."
    else
        say "WARNING: no apt-get -- remove the Caddy package by hand."
    fi
    rm -f "$APT_LIST" "$KEYRING"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq >/dev/null 2>&1 || true
    fi
    rm -rf "$ETC/caddy" "$CADDY_DATA/.local/share/caddy"
    say "Removed $ETC/caddy, Caddy's certificate storage and the apt repository setup.sh added."
fi

# -------------------------------------------------------------------- data
if [ "$PURGE_DATA" = "1" ] && [ "$HAS_DATA" = "1" ]; then
    rm -rf "$DATA"
    say "Deleted $DATA (keys included -- existing builds no longer activate)."
elif [ "$HAS_DATA" = "1" ]; then
    say "Kept $DATA -- keys, config and subscriptions survive a domain move;"
    say "delete it explicitly with --purge-data when it is really done."
fi

say ""
say "Rollback done. To set the server up again (new domain or same one):"
say "  sudo sh server/setup.sh"
