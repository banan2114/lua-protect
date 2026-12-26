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
#                   but us (another site, an import, a snippet, a global
#                   block of your own), while /etc/caddy holds a file this
#                   uninstall did not create, and while Caddy runs from
#                   another config (a --config elsewhere, caddy-api.service).
#                   Move those first; the Debian package's untouched stock
#                   site is not such a thing. Caddy's plain-HTTP port is
#                   closed too: the http_port this script wrote into the
#                   Caddyfile, else the one setup.sh recorded in
#                   server-data/http_port (which survives a plain uninstall),
#                   else 80.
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

# A port out of a one-line file: digits, leading zeros dropped, 1..65535, or
# nothing at all. Same normalisation as the Caddyfile's http_port line ("0800"
# is 800), and anything that is not a port -- a truncated file, a stray word --
# is ignored rather than turned into a firewall rule for some other port.
port_from_file() { # port_from_file FILE -> the port, or nothing
    [ -f "$1" ] || return 0
    _p=$(head -n 1 "$1" 2>/dev/null | tr -d ' \t\r')
    _p=$(printf '%s\n' "$_p" | sed 's/^0*//')
    case "$_p" in
        ''|*[!0-9]*) return 0 ;;
    esac
    [ "${#_p}" -le 5 ] || return 0
    if [ "$_p" -ge 1 ] && [ "$_p" -le 65535 ]; then
        printf '%s\n' "$_p"
    fi
    return 0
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
HAS_BLOCK=0; HOST=""; HTTPS_PORT=""; LEFTOVER=""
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
# The port --purge-caddy closes a firewall rule for, in this order: our own
# http_port in the Caddyfile (the authoritative one while the file still has
# it), then the value setup.sh recorded in server-data/http_port (a plain
# uninstall removes the Caddyfile line, and the purge may be a later run),
# then the default 80 a pre-existing install without either falls back to.
HTTP_PORT=80
HTTP_PORT_SRC="default"
_managed=$(managed_http_port "$CADDYFILE")
if [ -n "$_managed" ]; then
    _managed=$(printf '%s\n' "$_managed" | sed 's/^0*//')
    if [ -n "$_managed" ] && [ "${#_managed}" -le 5 ] &&
        [ "$_managed" -ge 1 ] && [ "$_managed" -le 65535 ]; then
        HTTP_PORT=$_managed
        HTTP_PORT_SRC="caddyfile"
    fi
fi
if [ "$HTTP_PORT_SRC" = "default" ]; then
    _recorded=$(port_from_file "$DATA/http_port")
    if [ -n "$_recorded" ]; then
        HTTP_PORT=$_recorded
        HTTP_PORT_SRC="state file"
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
elif [ "$HTTP_PORT_SRC" = "state file" ] && [ "$HTTP_PORT" != "80" ]; then
    say "  Caddy http_port     $HTTP_PORT (from $DATA/http_port -- the Caddyfile line is gone)"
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

# --purge-caddy deletes /etc/caddy and the package under it, so it only makes
# sense when the file holds nothing but our own markings and the Debian
# package's own placeholder. That is a whitelist, and a strict one: with our
# markings taken out (and only in the exact shape setup.sh writes them -- see
# below), nothing may remain except blank lines, comments and the untouched
# stock ":80" site. A global options block of the operator's own is enough to
# refuse: it can hold an email, a storage backend or an import that `rm -rf
# /etc/caddy` would destroy.
#
# "Exactly the shape setup.sh writes" matters because the discount is what
# makes the purge safe: a marked block with an extra address, an extra
# directive or a nested brace is not the block we wrote, and guessing where it
# ends is how somebody else's site gets deleted. Non-purge runs still remove
# whatever carries our marker -- that edit is small and the file is backed up.

managed_site_block_is_ours() { # 0 = the marked site block is exactly our shape
    [ -f "$CADDYFILE" ] || return 1
    awk -v want_site="https://$HOST${HTTPS_PORT:+:$HTTPS_PORT} {" '
        function trim(s) { sub(/[ \t\r]+$/, "", s); sub(/^[ \t]+/, "", s); return s }
        /^# lua-protect activation \(added by server\/setup\.sh\)[ \t\r]*$/ {
            if (found) bad = 1                 # two marked blocks: not our shape
            found = 1; stage = 1; next
        }
        found && stage == 1 {
            if (trim($0) != want_site) bad = 1  # our host:port, nothing glued on
            stage = 2; next
        }
        found && stage == 2 {
            if (trim($0) !~ /^reverse_proxy 127\.0\.0\.1:[0-9]+$/) bad = 1
            stage = 3; next
        }
        found && stage == 3 {
            if (trim($0) != "}") bad = 1
            stage = 4; next
        }
        END { exit(found && !bad && stage == 4 ? 0 : 1) }
    ' "$CADDYFILE"
}

managed_http_port_block_is_ours() { # 0 = the "added by" block holds only http_port
    [ -f "$CADDYFILE" ] || return 1
    awk '
        function trim(s) { sub(/[ \t\r]+$/, "", s); sub(/^[ \t]+/, "", s); return s }
        /^# lua-protect http_port \(added by/ {
            if (found) bad = 1
            found = 1; stage = 1; next
        }
        found && stage == 1 {
            if (trim($0) != "{") bad = 1
            stage = 2; next
        }
        found && stage == 2 {
            if (trim($0) !~ /^http_port[ \t]+[0-9]+$/) bad = 1
            stage = 3; next
        }
        found && stage == 3 {
            if (trim($0) != "}") bad = 1
            stage = 4; next
        }
        END { exit(found && !bad && stage == 4 ? 0 : 1) }
    ' "$CADDYFILE"
}

# 0 = something else is still served by $CADDYFILE; what is left over is kept
# in $LEFTOVER for the caller to list (and delete) -- the same file the verdict
# was made on, so the operator sees the lines that actually held it up.
serves_more_than_us() {
    [ -f "$CADDYFILE" ] || return 1
    _left="$CADDYFILE.lp-left.$$"
    _ours="$CADDYFILE.lp-ours.$$"
    # Strip our markings only when they are provably the ones we wrote; a
    # hand-edited block stays in the file and is judged below (which refuses).
    if managed_site_block_is_ours; then
        strip_managed_site_block < "$CADDYFILE" > "$_ours"
    else
        cat "$CADDYFILE" > "$_ours"
    fi
    if managed_http_port_block_is_ours; then
        strip_managed_http_port < "$_ours" > "$_left"
    else
        cat "$_ours" > "$_left"
    fi
    rm -f "$_ours"
    if awk '
        function trim(s) { sub(/[ \t\r]+$/, "", s); sub(/^[ \t]+/, "", s); return s }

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
            if (line == ":80 {" && !stock_seen) {
                state = "stock"; stock_seen = 1; body = 0; next
            }
            other = 1
        }
        END { exit(other ? 0 : 1) }
    ' "$_left"; then
        LEFTOVER="$_left"
        return 0
    fi
    rm -f "$_left"
    LEFTOVER=""
    return 1
}

# Nothing but the Caddyfile and the backups this script made may sit in its
# directory: a hand-kept snippet, a second config or a copied certificate is
# somebody's file, and `rm -rf $ETC/caddy` would take it.
caddy_etc_has_extras() { # 0 = $ETC/caddy holds more than the Caddyfile + backups
    [ -d "$ETC/caddy" ] || return 1
    for _entry in "$ETC/caddy"/* "$ETC/caddy"/.[!.]*; do
        [ -e "$_entry" ] || continue
        case "$(basename "$_entry")" in
            Caddyfile|Caddyfile.bak*) continue ;;
            *) printf '%s\n' "$_entry"; return 0 ;;
        esac
    done
    return 1
}

# Is Caddy being told to run some other config file, or driven through its
# admin API? Then /etc/caddy is not necessarily where its state lives and the
# purge would be removing something else's installation.
caddy_runs_another_config() {
    command -v systemctl >/dev/null 2>&1 || return 1
    _exec=$(systemctl cat caddy 2>/dev/null | awk '/^[[:space:]]*ExecStart=/ { print; exit }')
    case "$_exec" in
        *--config*)
            _cfg=$(printf '%s' "$_exec" |
                sed -n 's/.*--config[= ][[:space:]]*\([^ ]*\).*/\1/p')
            if [ -n "$_cfg" ] && [ "$_cfg" != "$CADDYFILE" ]; then
                say "Caddy is started with --config $_cfg, not $CADDYFILE:"
                printf '%s\n' "$_exec" | sed 's/^/    /'
                return 0
            fi
            ;;
    esac
    # The Debian package ships caddy-api.service next to caddy.service, so the
    # unit merely existing means nothing; enabled or running does.
    if systemctl is-enabled --quiet caddy-api 2>/dev/null ||
        systemctl is-active --quiet caddy-api 2>/dev/null; then
        say "caddy-api.service is enabled or running: Caddy is managed through"
        say "its admin API there, not from $CADDYFILE."
        return 0
    fi
    return 1
}

if [ "$PURGE_CADDY" = "1" ] && serves_more_than_us; then
    say "ERROR: $CADDYFILE serves more than the lua-protect block:"
    awk '{ line = $0; sub(/[ \t\r]+$/, "", line)
           sub(/^[ \t]+/, "", line)
           if (line == "" || line ~ /^#/) next
           print NR ": " $0 }' "$LEFTOVER" | sed 's/^/    /'
    rm -f "$LEFTOVER"
    if ! managed_site_block_is_ours; then
        say "The block marked lua-protect is not the shape setup.sh writes any"
        say "more (something was added to it), so it was not taken out of the"
        say "list above."
    fi
    say "Move or delete those first, or re-run without --purge-caddy to remove"
    say "only what lua-protect added."
    die "$CADDYFILE still serves something that is not ours"
fi

_extras=""
if [ "$PURGE_CADDY" = "1" ]; then
    _extras=$(caddy_etc_has_extras) || _extras=""   # 1 = nothing extra (set -e)
fi
if [ -n "$_extras" ]; then
    say "ERROR: $ETC/caddy holds files this uninstall did not create:"
    printf '%s\n' "$_extras" | sed 's/^/    /'
    say "Move them out of the way first, or re-run without --purge-caddy."
    die "$ETC/caddy holds more than the Caddyfile and its backups"
fi

if [ "$PURGE_CADDY" = "1" ] && caddy_runs_another_config; then
    die "Caddy is not running from $CADDYFILE -- nothing was purged"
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
        # The value was resolved in the inventory, before any edit: our
        # http_port line out of the Caddyfile, else the copy setup.sh left in
        # server-data/http_port (which is what makes a later --purge-caddy
        # still close the right port after a plain uninstall took the line
        # away), else 80 for an install older than that file.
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
