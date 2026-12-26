#!/bin/sh
# Interactive one-command setup of the activation backend on a Linux box:
# asks a few questions, then does the rest -- keys and config through
# tools/server.lua, a systemd unit, Caddy with a TLS certificate in front
# (it really wants its own certs in /var/lib/caddy) -- and verifies the
# result end to end. Run it as root:
#
#   sudo sh server/setup.sh
#
# The manual way (tools/server.lua init/doctor/run by hand, your own
# nginx/Caddy) keeps working exactly as before; this is only a launcher
# over the same pieces. Re-running is safe: existing config is patched,
# an existing Caddy site for the backend is left alone.
#
# Overrides for odd environments (containers, chroots): SETUP_ETC=/etc is
# where the Caddyfile and the unit go; SETUP_ASSUME_ROOT=1 skips the root
# check. LUAJIT/HOST integers are not read from the environment on purpose:
# the answers are the point of the script.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
ETC=${SETUP_ETC:-/etc}
DATA="$ROOT/server-data"

say() { printf '%s\n' "$*"; }
die() { say "ERROR: $*"; exit 1; }

# ask VAR "Prompt" "default value"
ask() {
    printf '%s [%s]: ' "$2" "$3"
    read -r "$1" || true
    eval "$1=\${$1:-\$3}"
}

num_ok() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac }

port_busy() { # TCP $1 already listening?
    if command -v ss >/dev/null 2>&1; then
        ss -tln 2>/dev/null | grep -Eq ":$1[[:space:]]"
        return $?
    fi
    # No ss (iproute2): fall back to a bind test (python3 is required anyway).
    python3 - "$1" <<'PYEOF'
import socket, sys
port = int(sys.argv[1])
def busy(family, address):
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(address)
        return False
    except OSError:
        return True
    finally:
        sock.close()
sys.exit(0 if busy(socket.AF_INET, ("0.0.0.0", port)) or busy(socket.AF_INET6, ("::", port)) else 1)
PYEOF
}

port_owner() { # process name(s) listening on TCP $1, comma-separated (may be empty)
    command -v ss >/dev/null 2>&1 || return 0
    ss -tlnp 2>/dev/null | grep -E ":$1[[:space:]]" | awk -F'"' 'NF > 2 {print $2}' | sort -u | paste -sd,
}

port_owned_by() { # port_owned_by PORT NAME
    case ",$(port_owner "$1")," in
        *",$2,"*) return 0 ;;
        *) return 1 ;;
    esac
}

valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

next_free_port() { # first free TCP port at or above $1 (prints nothing if none)
    _nfp=$1
    while [ "$_nfp" -le 65535 ]; do
        if ! port_busy "$_nfp"; then
            printf '%s\n' "$_nfp"
            return 0
        fi
        _nfp=$((_nfp + 1))
    done
    return 1
}

set_env() { # set_env FILE KEY VALUE
    if grep -q "^$2=" "$1" 2>/dev/null; then
        sed -i.bak "s|^$2=.*|$2=$3|" "$1" && rm -f "$1.bak"
    else
        printf '%s=%s\n' "$2" "$3" >> "$1"
    fi
}

# A global http_port option has to be the first block of a Caddyfile and there
# can be only one, so it cannot be appended like the site block. Our own copy
# is marked and rewritten on every run; a global block the operator wrote is
# respected -- the option goes inside it, and an http_port already set there to
# something else stops the run instead of fighting over the port silently.
strip_managed_http_port() { # our marked http_port bits out of a Caddyfile on stdin
    awk '
        skip_next { skip_next = 0; next }
        /^# lua-protect http_port \(managed by/ { skip_next = 1; next }
        /^# lua-protect http_port \(added by/ { in_block = 1; next }
        in_block { if ($0 ~ /^}[[:space:]]*$/) in_block = 0; next }
        { print }
    '
}

managed_http_port() { # value of OUR http_port line in a Caddyfile (empty if none)
    # Only the two shapes this script writes count: the standalone block
    # ("added by", the value is the line after the opening brace) and the line
    # with our marker inside a global block the operator wrote ("managed by").
    # An unmanaged http_port is deliberately not read -- caddy_set_http_port
    # reports that conflict by itself. No Caddyfile yet: nothing to reuse.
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

# Ports are compared as strings later on, so "080" must not sneak past a check
# as something other than 80: drop the leading zeros the operator may type.
norm_port() { # norm_port VALUE -> the value without leading zeros
    printf '%s\n' "$1" | sed 's/^0*//'
}

caddy_set_http_port() { # caddy_set_http_port FILE PORT
    _cf=$1
    _cp=$2
    [ -f "$_cf" ] || : > "$_cf"
    _body="$_cf.lp-body.$$"
    _new="$_cf.lp-new.$$"
    strip_managed_http_port < "$_cf" > "$_body" || { rm -f "$_body"; die "could not read $CADDYFILE"; }
    if [ "$(awk '/^[[:space:]]*#/ { next } /^[[:space:]]*$/ { next } { print; exit }' "$_body")" = "{" ]; then
        _have=$(awk '/^[[:space:]]*http_port([[:space:]]|$)/ { print $2; exit }' "$_body")
        if [ -n "$_have" ] && [ "$_have" != "$_cp" ]; then
            rm -f "$_body"
            say "WARNING: $CADDYFILE sets http_port $_have in its own global options:"
            grep -n '^[[:space:]]*http_port' "$_cf" | sed 's/^/    /'
            say "This run needs http_port $_cp -- change that line and re-run the script."
            die "Caddyfile http_port $_have conflicts with the chosen HTTP port $_cp"
        fi
        if [ -n "$_have" ]; then
            cat "$_body" > "$_cf"
            rm -f "$_body"
            say "Caddyfile already sets http_port $_have in its global options."
            return 0
        fi
        awk -v port="$_cp" '
            !inserted && /^[[:space:]]*\{[[:space:]]*$/ {
                print
                print "# lua-protect http_port (managed by server/setup.sh)"
                print "\thttp_port " port
                inserted = 1
                next
            }
            { print }
        ' "$_body" > "$_new" && cat "$_new" > "$_cf" || { rm -f "$_body" "$_new"; die "could not add http_port to $CADDYFILE"; }
        rm -f "$_body" "$_new"
        say "Set http_port $_cp inside the Caddyfile's existing global options."
        return 0
    fi
    {
        printf '# lua-protect http_port (added by server/setup.sh; must stay the first block)\n'
        printf '{\n\thttp_port %s\n}\n' "$_cp"
        cat "$_body"
    } > "$_new" && cat "$_new" > "$_cf" || { rm -f "$_body" "$_new"; die "could not write http_port into $CADDYFILE"; }
    rm -f "$_body" "$_new"
    say "Caddyfile: global option http_port $_cp."
}

wait_url() { # wait_url URL SECONDS -- bounded wait for a body of exactly "ok" (our /health), never forever
    _t=0
    while [ "$_t" -lt "$2" ]; do
        [ "$(curl -fsS --max-time 2 "$1" 2>/dev/null)" = "ok" ] && return 0
        sleep 2
        _t=$((_t + 2))
    done
    return 1
}

say "== lua-protect activation server setup =="
if [ "$(id -u)" != "0" ] && [ -z "${SETUP_ASSUME_ROOT:-}" ]; then
    die "root (or sudo) is required: this script installs packages and writes to /etc and systemd. Run it as: sudo sh server/setup.sh"
fi

# ---------------------------------------------------------- prerequisites
command -v python3 >/dev/null 2>&1 \
    || die "python3 not found. Install it: apt install python3 (3.10+ required)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || die "python3 is older than 3.10 -- the server needs at least 3.10"

LUAJIT=${LUAJIT:-$(command -v luajit || true)}
if [ -z "$LUAJIT" ] && command -v apt-get >/dev/null 2>&1; then
    say "No luajit found -- installing via apt (tools/server.lua needs it)..."
    apt-get update -qq && apt-get install -y -qq luajit >/dev/null
    LUAJIT=$(command -v luajit || true)
fi
[ -n "$LUAJIT" ] || die "no luajit and could not install it. Manually: apt install luajit"

# Partial previous runs must stop here, before any question: server.lua init
# refuses to overwrite existing key files, so a half-made server-data/ would
# die inside init (or limp past doctor into a unit that cannot start).
missing=""; present=""
for _f in config.env secret.key signer.key; do
    if [ -f "$DATA/$_f" ]; then present="$present $_f"; else missing="$missing $_f"; fi
done
if [ -n "$missing" ] && [ -n "$present" ]; then
    say "ERROR: $DATA is a partial setup (present:$present; missing:$missing)."
    say "init refuses to overwrite existing key files, so this script cannot"
    say "complete it in place. Restore the missing files from a backup, or move"
    say "the directory aside and re-run (mv $DATA ${DATA}.partial) -- that mints"
    say "NEW keys, and already-built modules/artifacts stop matching this server."
    die "incomplete server-data; restore the missing files or move it aside"
fi

# ---------------------------------------------------------------- prompts
say ""
say "Answer the questions (Enter = the default shown in brackets)."
ask HOST "Domain or IP of this server" ""
if [ -z "$HOST" ]; then
    # Auto-detect the public IPv4. -4 matters: on a dual-stack host curl
    # otherwise happily returns the IPv6 address, which cannot be a
    # Caddy site address here (and the validation below would kill the
    # whole run). Echo services first, then the local interface list --
    # filtered to a global IPv4 (no IPv6, loopback, link-local or
    # RFC1918, which would only offer a nip.io name for the wrong IP).
    # Anything undetected falls through to asking the user by hand.
    HOST=""
    for _url in https://ifconfig.me https://icanhazip.com; do
        _det=$(curl -4 -fsS --max-time 3 "$_url" 2>/dev/null || true)
        case "$_det" in
            *[!0-9.]*|*.*.*.*.*|'') ;;       # not a clean IPv4 literal: next source
            *.*.*.*) HOST="$_det"; break ;;  # exactly-shaped IPv4: accept
            *) ;;                            # digits/dots, wrong shape: next source
        esac
    done
    if [ -z "$HOST" ]; then
        for _tok in $(hostname -I 2>/dev/null); do
            case "$_tok" in
                *[!0-9.]*|*.*.*.*.*) continue ;;  # IPv6 / not IPv4-shaped / >3 dots
                *.*.*.*) ;;                        # IPv4-shaped: judge below
                *) continue ;;
            esac
            case "$_tok" in
                0.*|10.*|127.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) continue ;;
            esac
            HOST="$_tok"; break
        done
    fi
    if [ -n "$HOST" ]; then
        say "Detected server address: $HOST"
    else
        say "Could not auto-detect a public IPv4 address."
        ask HOST "Domain or IP of this server" ""
        [ -n "$HOST" ] || die "no server address given -- re-run and enter a domain or IPv4 at the first prompt"
    fi
fi

# Reject anything that cannot be a DNS name in a Caddyfile site address or a
# URL -- catching it here beats a Caddy config error after keys were made.
case "$HOST" in
    *:*)
        die "IPv6 literals are not supported as the site address (Caddy would need brackets; this script does not do IPv6 hosts). Enter a hostname instead." ;;
    .*|*.|*..*)
        die "invalid host '$HOST': malformed dotted name (leading, trailing or doubled dots)." ;;
    *[!A-Za-z0-9.-]*)
        die "invalid host '$HOST': expected a domain name or IPv4 address (letters, digits, dots, hyphens)." ;;
esac

# A bare IP gets only Caddy's internal CA certificate, which clients refuse
# (the lease POST would fail TLS verification). Hostnames get a public
# Let's Encrypt certificate, so offer a wildcard-DNS name for the IP.
case "$HOST" in
    *[!0-9.]*)
        : ;;  # a hostname (or an IPv6 literal) -- nothing to offer
    *.*.*.*)
        say ""
        say "Notice: $HOST is a bare IP address. Caddy serves IPs with its own"
        say "internal CA certificate, which clients do not trust. A hostname"
        say "pointing at this server gets a public Let's Encrypt certificate."
        ask USE_NIP "Use $HOST.nip.io (free wildcard DNS for your IP)? Y/n" "y"
        case "$USE_NIP" in
            n|N|no|NO) die "refusing a bare-IP site: clients would reject Caddy's internal CA certificate. Re-run and accept the nip.io name, or enter a real domain at the first prompt." ;;
            *) HOST="$HOST.nip.io" ;;
        esac
        ;;
esac

# Installed but switched off (by the operator, or a previous crashed run)?
# Say so now; both services are (re)started at the end regardless.
if command -v systemctl >/dev/null 2>&1; then
    if systemctl cat lua-protect-activate >/dev/null 2>&1 && ! systemctl is-active --quiet lua-protect-activate; then
        say "Note: lua-protect-activate is installed but stopped -- it will be started at the end."
    fi
    if systemctl cat caddy >/dev/null 2>&1 && ! systemctl is-active --quiet caddy; then
        say "Note: Caddy is installed but stopped -- it will be restarted at the end."
    fi
fi

HTTPS_PORT=9443
tries=0
while port_busy "$HTTPS_PORT"; do
    if port_owned_by "$HTTPS_PORT" caddy && [ "$(curl -fsS --max-time 2 "https://$HOST:$HTTPS_PORT/health" 2>/dev/null)" = "ok" ]; then
        say "Caddy already serves https://$HOST:$HTTPS_PORT (previous run) -- keeping that port."
        break
    fi
    if port_owned_by "$HTTPS_PORT" caddy && grep -A3 "lua-protect activation" "$ETC/caddy/Caddyfile" 2>/dev/null | grep -q ":$HTTPS_PORT"; then
        say "Caddy already listens on port $HTTPS_PORT with an activation site (for another address) -- keeping that port; the address mismatch is reported below."
        break
    fi
    # Counted here, where the port is known to be busy: an answer that frees
    # the port ends the loop below without a false "all ports are busy".
    tries=$((tries + 1))
    [ "$tries" -le 5 ] || die "all suggested ports are busy -- free one and run the script again"
    owner=$(port_owner "$HTTPS_PORT")
    say "Port $HTTPS_PORT is already listening${owner:+ (owned by $owner)} -- pick another outside HTTPS port."
    suggested=$(next_free_port 9443 || true)
    [ -n "$suggested" ] || die "no free outside HTTPS port found -- free one and re-run"
    ask HTTPS_PORT "Caddy HTTPS port (outside)" "$suggested"
    valid_port "$HTTPS_PORT" || die "port must be a number between 1 and 65535: $HTTPS_PORT"
    HTTPS_PORT=$(norm_port "$HTTPS_PORT")
done

BACKEND_PORT=18080
tries=0
while port_busy "$BACKEND_PORT"; do
    if [ "$(curl -fsS --max-time 2 "http://127.0.0.1:$BACKEND_PORT/health" 2>/dev/null)" = "ok" ]; then
        say "An activation server already answers on port $BACKEND_PORT (body ok)."
        owner=$(port_owner "$BACKEND_PORT")
        say "Owner: ${owner:-unknown}. If that is a hand-started server, the systemd"
        say "service cannot bind the port until it stops."
        ask STOP_MANUAL "Stop it now so systemd can take over? Y/n" "n"
        case "$STOP_MANUAL" in
            y|Y|yes|YES)
                if command -v fuser >/dev/null 2>&1; then
                    fuser -k "$BACKEND_PORT/tcp" >/dev/null 2>&1 && say "Stopped the process holding port $BACKEND_PORT."
                else
                    say "No fuser available -- stop it by PID from: ss -tlnp | grep ':$BACKEND_PORT '"
                fi
                ;;
            *) say "Leaving it running for now; stop it later with: fuser -k $BACKEND_PORT/tcp" ;;
        esac
        break
    fi
    # Same as the HTTPS loop: only a still-busy port may run out of tries.
    tries=$((tries + 1))
    [ "$tries" -le 5 ] || die "all suggested ports are busy -- free one and run the script again"
    owner=$(port_owner "$BACKEND_PORT")
    say "Port $BACKEND_PORT is already listening${owner:+ (owned by $owner)} and is not the activation backend."
    suggested=$(next_free_port 18080 || true)
    [ -n "$suggested" ] || die "no free backend port found -- free one and re-run"
    ask BACKEND_PORT "Server backend port (127.0.0.1)" "$suggested"
    valid_port "$BACKEND_PORT" || die "port must be a number between 1 and 65535: $BACKEND_PORT"
    BACKEND_PORT=$(norm_port "$BACKEND_PORT")
done

# Caddy's automatic HTTPS also listens on a plain-HTTP port -- 80 by default,
# for HTTP->HTTPS redirects and for the ACME HTTP-01 challenge that proves the
# name for the first certificate. On a shared box :80 often already belongs to
# something else (xray, a panel, an older web server), and this script never
# stops or kills that process: Caddy just gets another HTTP port instead.
# The honest cost of that: without :80 the HTTP-01 challenge cannot work at
# all, so the first certificate depends on TLS-ALPN-01 (Caddy attempts it on
# $HTTPS_PORT during issuance), on DNS-01, or on a certificate of your own.
HTTP_PORT=80
HTTP_PORT_OK=0
if ! port_busy 80; then
    say "Port 80 is free -- Caddy will use it for redirects and ACME validation."
    HTTP_PORT_OK=1
elif port_owned_by 80 caddy; then
    if command -v systemctl >/dev/null 2>&1 && ! systemctl cat caddy >/dev/null 2>&1; then
        die "a Caddy process owns :80 but there is no systemd caddy unit (Docker or a manual run?). This script manages Caddy as a systemd service -- stop that instance, or add the site block by hand (docs/server.md)."
    fi
    say "Port 80 is already listening, owned by Caddy -- reused for redirects/ACME."
    HTTP_PORT_OK=1
else
    owner=$(port_owner 80)
    say "Port 80 is already in use${owner:+ (owned by $owner)} -- this script will not stop it."
    # A re-run on this same box must keep the port the previous run wrote into
    # the Caddyfile, not offer +1 every time (and the operator should not have
    # to retype it). Only OUR line counts (managed_http_port); a port that is
    # busy with something that is not Caddy, or that collides with the other
    # two ports, is not reused -- the question below then applies. When :80 is
    # free again this whole branch is skipped on purpose: going back to 80 is
    # what restores HTTP-01.
    _prev=$(managed_http_port "$ETC/caddy/Caddyfile")
    if [ -n "$_prev" ]; then
        _prev=$(norm_port "$_prev")
        if valid_port "$_prev" && [ "$_prev" != 80 ] &&
            [ "$_prev" != "$HTTPS_PORT" ] && [ "$_prev" != "$BACKEND_PORT" ] &&
            { ! port_busy "$_prev" || port_owned_by "$_prev" caddy; }; then
            HTTP_PORT=$_prev
            HTTP_PORT_OK=1
            if [ -n "$owner" ]; then
                say "previous run's port $HTTP_PORT reused (from $ETC/caddy/Caddyfile); :80 stays with $owner."
            else
                say "previous run's port $HTTP_PORT reused (from $ETC/caddy/Caddyfile); :80 stays with whoever holds it."
            fi
        fi
    fi
    if [ "$HTTP_PORT_OK" = 0 ]; then
        say "Caddy normally uses :80 for HTTP->HTTPS redirects and the ACME HTTP-01"
        say "challenge. On another HTTP port HTTP-01 cannot work: the first certificate"
        say "then relies on TLS-ALPN-01 (Caddy tries it on $HTTPS_PORT), on DNS-01, or"
        say "on a certificate of your own -- see docs/server.md."
        say "Inspect the owner with: ss -tlnp | grep ':80 '"
    fi
fi
tries=0
while [ "$HTTP_PORT_OK" = 0 ]; do
    # Counted before asking, so the fifth answer that is free still counts:
    # this dies only when the port is (again) busy on the sixth pass.
    tries=$((tries + 1))
    [ "$tries" -le 5 ] || die "all suggested ports are busy -- free one and run the script again"
    suggested=$(next_free_port 8880 || true)
    # The HTTP port must differ from the outside HTTPS port and from the
    # backend port, so a suggestion equal to either is no suggestion at all
    # (Caddy cannot bind one port twice, and the collision checks below would
    # only stop the run after the operator typed the very default offered).
    while [ -n "$suggested" ] &&
        { [ "$suggested" = "$HTTPS_PORT" ] || [ "$suggested" = "$BACKEND_PORT" ]; }; do
        suggested=$(next_free_port $((suggested + 1)) || true)
    done
    [ -n "$suggested" ] || die "no free HTTP port found at or above 8880 -- free one and re-run"
    ask HTTP_PORT "Caddy HTTP port (outside)" "$suggested"
    valid_port "$HTTP_PORT" || die "port must be a number between 1 and 65535: $HTTP_PORT"
    HTTP_PORT=$(norm_port "$HTTP_PORT")
    [ "$HTTP_PORT" != "$HTTPS_PORT" ] || die "Caddy HTTP port and outside HTTPS port are both $HTTP_PORT -- they must differ"
    [ "$HTTP_PORT" != "$BACKEND_PORT" ] || die "Caddy HTTP port and backend port are both $HTTP_PORT -- they must differ"
    if port_busy "$HTTP_PORT"; then
        owner=$(port_owner "$HTTP_PORT")
        say "Port $HTTP_PORT is already in use${owner:+ (owned by $owner)} -- pick another."
    else
        HTTP_PORT_OK=1
    fi
done
if [ "$HTTP_PORT" != 80 ]; then
    say "Caddy HTTP port: $HTTP_PORT (port 80 stays with whoever holds it)."
    say "ACME HTTP-01 cannot succeed on $HTTP_PORT: the certificate must come from"
    say "TLS-ALPN-01 on $HTTPS_PORT (automatic, but that port has to be reachable"
    say "from the internet), from DNS-01, or from your own certificate. To get"
    say "HTTP-01 back, free :80 and re-run -- see docs/server.md."
fi

# The prompts see one port at a time, and a port that is free right now can
# still be the wrong choice: Caddy's HTTP port must differ from the outside
# HTTPS port (one process cannot listen twice on one port) and from the
# backend port, and the outside HTTPS port must differ from the backend port
# (Caddy cannot proxy to itself -- every lease request would loop).
[ "$HTTPS_PORT" != "$HTTP_PORT" ] || die "outside HTTPS port and Caddy HTTP port are both $HTTPS_PORT -- they must differ"
[ "$BACKEND_PORT" != "$HTTP_PORT" ] || die "backend port and Caddy HTTP port are both $BACKEND_PORT -- pick another backend port"
[ "$HTTPS_PORT" != "$BACKEND_PORT" ] || die "outside HTTPS port and backend port are both $HTTPS_PORT -- they must differ (Caddy proxies outside -> backend)"

ask DAYS "Lease lifetime, days" "30"
{ num_ok "$DAYS" && [ "${#DAYS}" -le 6 ] && [ "$DAYS" -ge 1 ]; } ||
    die "lease lifetime must be a whole number of days between 1 and 999999: $DAYS"
ask APPROVE_ANS "Approve new machines manually (approve)? Y/n" "y"
case "$APPROVE_ANS" in n|N|no|NO) APPROVE=open ;; *) APPROVE=approve ;; esac

say ""
say "Resulting setup: https://$HOST:$HTTPS_PORT/activate -> Caddy -> 127.0.0.1:$BACKEND_PORT, $DAYS-day leases, approve=$APPROVE"

# ------------------------------------------------------- keys and config
mkdir -p "$DATA"
FIRST_SECRET=0
[ -f "$DATA/secret.key" ] || FIRST_SECRET=1
if [ ! -f "$DATA/config.env" ]; then
    say "Creating server-data/ (keys and config.env)..."
    if [ "$APPROVE" = "approve" ]; then
        "$LUAJIT" tools/server.lua init --dir server-data --port "$BACKEND_PORT" --days "$DAYS" --approve >/dev/null
    else
        "$LUAJIT" tools/server.lua init --dir server-data --port "$BACKEND_PORT" --days "$DAYS" >/dev/null
    fi
else
    say "config.env already exists -- updating only ports, lease days and approve mode."
fi
set_env "$DATA/config.env" ACTIVATION_HOST 127.0.0.1
set_env "$DATA/config.env" ACTIVATION_PORT "$BACKEND_PORT"
set_env "$DATA/config.env" ACTIVATION_DAYS "$DAYS"
set_env "$DATA/config.env" ACTIVATION_APPROVE "$APPROVE"
# Remember the public URL where builders look for it: tools/protect.sh
# defaults its activation URL prompt to ACTIVATION_URL, so a build right
# after setup needs no typing (and no guessing at loopback).
set_env "$DATA/config.env" ACTIVATION_URL "https://$HOST:$HTTPS_PORT/activate"

say "Checking configuration (doctor)..."
"$LUAJIT" tools/server.lua doctor --dir server-data \
    || say "doctor reported problems above -- continuing; the final health checks will show the truth."

# ------------------------------------------------------------------- Caddy
if ! command -v caddy >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 \
        || die "no Caddy and no apt-get. Install Caddy manually: https://caddyserver.com/docs/install -- then run this script again"
    say "Installing Caddy from the apt repository..."
    install -d -m 0755 /usr/share/keyrings
    # Download-then-dearmor, not a pipe: POSIX sh has no pipefail, so a failed
    # curl in a pipe would feed gpg garbage and die with a misleading error.
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key -o "$DATA/.caddy-gpg.key" \
        || die "failed to download Caddy's signing key (network?)"
    gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg "$DATA/.caddy-gpg.key" \
        || die "failed to dearmor Caddy's signing key"
    rm -f "$DATA/.caddy-gpg.key"
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt -o /etc/apt/sources.list.d/caddy-stable.list \
        || die "failed to download Caddy's apt sources (network?)"
    apt-get update -qq && apt-get install -y caddy >/dev/null
fi

CADDYFILE="$ETC/caddy/Caddyfile"
mkdir -p "$ETC/caddy"
caddy_set_http_port "$CADDYFILE" "$HTTP_PORT"
if grep -q "lua-protect activation" "$CADDYFILE" 2>/dev/null; then
    if grep -q "https://$HOST:$HTTPS_PORT" "$CADDYFILE" &&
        grep -q "reverse_proxy 127.0.0.1:$BACKEND_PORT" "$CADDYFILE"; then
        say "Activation site already present in Caddy -- leaving it as is."
    else
        say "WARNING: Caddyfile already has an activation site, but not for https://$HOST:$HTTPS_PORT -> 127.0.0.1:$BACKEND_PORT:"
        grep -A3 "lua-protect activation" "$CADDYFILE" | sed 's/^/    /'
        say "Patch that block to the address above (host, outside port, proxy target), restart Caddy,"
        say "and re-run this script -- it will not rewrite an existing site by itself."
        die "existing Caddy site points elsewhere; fix the block above and re-run"
    fi
else
    if grep -q "https://$HOST:$HTTPS_PORT" "$CADDYFILE" 2>/dev/null; then
        say "WARNING: Caddyfile already has a site for https://$HOST:$HTTPS_PORT that this"
        say "script did not write (no marker comment); Caddy cannot serve one address"
        say "from two blocks. The existing block:"
        grep -n -B1 -A3 "https://$HOST:$HTTPS_PORT" "$CADDYFILE" | sed 's/^/    /'
        say "Point that block at 127.0.0.1:$BACKEND_PORT yourself, or remove it and re-run."
        die "unmanaged Caddy site for the same address already exists"
    fi
    [ -f "$CADDYFILE" ] && cp "$CADDYFILE" "$CADDYFILE.bak.$(date +%s)"
    {
        printf '\n# lua-protect activation (added by server/setup.sh)\n'
        printf 'https://%s:%s {\n' "$HOST" "$HTTPS_PORT"
        printf '    reverse_proxy 127.0.0.1:%s\n' "$BACKEND_PORT"
        printf '}\n'
    } >> "$CADDYFILE"
    say "Added the site to $CADDYFILE (the old file was kept next to it as .bak.*)."
fi

if command -v ufw >/dev/null 2>&1; then
    ufw allow "$HTTPS_PORT/tcp" >/dev/null 2>&1 || true
    ufw allow "$HTTP_PORT/tcp" >/dev/null 2>&1 || true
    say "Firewall: ports $HTTPS_PORT and $HTTP_PORT opened (if ufw is active)."
fi

# ------------------------------------------------------------- activation
# The backend is a lease signer: it has no business running as root, so the
# systemd unit drops to its own system user and gets a sandbox around it
# (below). The nohup fallback further down is untouched -- without systemd
# there is no unit, no service user and no sandbox, only the same two
# background processes as before.
UNIT="$ETC/systemd/system/lua-protect-activate.service"
SERVICE_USER=lua-protect

# The sandbox lines, one per line, in the order they go into [Service].
# ReadWritePaths is the data directory (the store and the keys); everything
# else on the filesystem is read-only to the service. ProtectHome is
# read-only rather than true on purpose: a checkout under a home directory
# still has to be readable for WorkingDirectory/ExecStart to work.
unit_hardening() {
    cat <<HARDENING
User=$SERVICE_USER
Group=$SERVICE_USER
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
ReadWritePaths=$DATA
ProtectKernelTunables=true
ProtectControlGroups=true
CapabilityBoundingSet=
HARDENING
}

if command -v systemctl >/dev/null 2>&1; then
    # ---- the service user, idempotently
    command -v useradd >/dev/null 2>&1 \
        || die "no useradd to create the $SERVICE_USER service account. Create it by hand (useradd --system --no-create-home --shell /usr/sbin/nologin $SERVICE_USER), then re-run this script."
    if id "$SERVICE_USER" >/dev/null 2>&1; then
        say "The $SERVICE_USER system user already exists."
    else
        useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER" \
            || die "useradd could not create the $SERVICE_USER service account"
        say "Created the $SERVICE_USER system user (system account, no home, nologin)."
    fi
    # Every run, not only the first: an existing installation made by an
    # older version of this script has server-data/ owned by root, and the
    # service user has to be able to write its store there.
    chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA" \
        || die "could not give $DATA to $SERVICE_USER"
    say "Data directory $DATA belongs to $SERVICE_USER:$SERVICE_USER."

    # ---- can the service user actually reach this checkout?
    # Probed before the unit is written or started: a checkout under /root,
    # or under a $HOME with mode 700, is unreadable to the service user, and
    # the unit would then restart-loop instead of saying why. No chmod of
    # $HOME here -- the fix is to move the repository, not to open the home
    # directory up.
    command -v runuser >/dev/null 2>&1 \
        || die "no runuser (util-linux) to check what $SERVICE_USER can reach. Install util-linux and re-run this script."
    unreachable=""
    runuser -u "$SERVICE_USER" -- test -x "$ROOT" 2>/dev/null || unreachable="$ROOT"
    runuser -u "$SERVICE_USER" -- test -r "$ROOT/tools/server.lua" 2>/dev/null \
        || unreachable="${unreachable:-$ROOT/tools/server.lua}"
    runuser -u "$SERVICE_USER" -- test -x "$LUAJIT" 2>/dev/null \
        || unreachable="${unreachable:-$LUAJIT}"
    if [ -n "$unreachable" ]; then
        say "ERROR: $SERVICE_USER cannot reach this checkout (first failure: $unreachable)."
        say "The unit runs the server as $SERVICE_USER, so a repository under /root --"
        say "or under a \$HOME directory with mode 700 -- cannot work: the service"
        say "would start and die on WorkingDirectory/ExecStart."
        say "Move the repository where the service user can read it, for example:"
        say "    mv $ROOT /opt/lua-protect"
        say "    cd /opt/lua-protect && sudo sh server/setup.sh"
        die "checkout is not reachable by $SERVICE_USER -- move it to /opt/lua-protect and re-run"
    fi
    say "$SERVICE_USER can reach $ROOT and its tools/server.lua."
    # Readable is not the same as writable: with ProtectHome=read-only the
    # checkout stays readable, but systemd does not honour ReadWritePaths=
    # entries below /home, so the store could not be written from a home
    # directory. Say it now instead of at the first lease.
    case "$DATA" in
        /home/*)
            say "WARNING: $DATA is under /home. The unit can read the checkout there,"
            say "but ProtectHome=read-only also covers ReadWritePaths= below /home, so"
            say "the service may not be able to write its store. /opt/lua-protect is"
            say "the location this script expects -- move the repository there."
            ;;
    esac

    # ---- the unit itself
    if [ ! -f "$UNIT" ]; then
        mkdir -p "$ETC/systemd/system"
        {
            printf '[Unit]\nDescription=lua-protect activation backend\nAfter=network-online.target\n\n'
            printf '[Service]\nType=simple\nWorkingDirectory=%s\n' "$ROOT"
            printf 'ExecStart=%s %s/tools/server.lua run --dir %s/server-data\n' "$LUAJIT" "$ROOT" "$ROOT"
            unit_hardening
            printf 'Restart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n'
        } > "$UNIT"
        say "Created the lua-protect-activate systemd unit (runs as $SERVICE_USER)."
    else
        if grep -q "^WorkingDirectory=$ROOT$" "$UNIT" && grep -q "tools/server.lua run" "$UNIT"; then
            # Same checkout: an older unit (root, no sandbox) is patched in
            # place. WorkingDirectory and ExecStart are left exactly as they
            # are; the hardening lines go in after [Service], once each, and
            # a key the operator already set differently is never rewritten.
            missing=""
            conflict=0
            while IFS= read -r pair; do
                [ -n "$pair" ] || continue
                key=${pair%%=*}
                have=$(awk -v k="$key" 'index($0, k "=") == 1 { print; exit }' "$UNIT")
                if [ -z "$have" ]; then
                    missing="$missing$pair
"
                elif [ "$have" != "$pair" ]; then
                    say "WARNING: the unit already sets '$have', this version would use '$pair' -- leaving the existing value alone."
                    say "         If that user cannot write $DATA, the service will fail to keep its store."
                    conflict=1
                fi
            done <<EOF
$(unit_hardening)
EOF
            if [ -n "$missing" ]; then
                cp "$UNIT" "$UNIT.bak.$(date +%s)"
                if awk -v keys="$missing" '
                    !inserted && /^\[Service\][[:space:]]*$/ {
                        print
                        n = split(keys, lines, "\n")
                        for (i = 1; i <= n; i++) if (lines[i] != "") print lines[i]
                        inserted = 1
                        next
                    }
                    { print }
                    END { if (!inserted) exit 3 }
                ' "$UNIT" > "$UNIT.new.$$" && cat "$UNIT.new.$$" > "$UNIT"; then
                    rm -f "$UNIT.new.$$"
                    say "Patched the existing unit: added $(printf '%s' "$missing" | tr '\n' ' ')(backup: $UNIT.bak.*)."
                else
                    rm -f "$UNIT.new.$$"
                    die "could not add the hardening lines to $UNIT (no [Service] section?), the original is untouched and backed up next to it"
                fi
            fi
            if [ -z "$missing" ] && [ "$conflict" = 0 ]; then
                say "systemd unit already exists and already has the service user and sandbox -- leaving it alone."
            fi
        else
            say "WARNING: an existing lua-protect-activate unit points elsewhere:"
            grep -E '^(WorkingDirectory|ExecStart)=' "$UNIT" | sed 's/^/    /'
            say "This checkout is $ROOT. Fix those lines in $UNIT, or remove the unit and re-run."
            die "stale systemd unit from another checkout (or a moved repo)"
        fi
    fi

    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now lua-protect-activate >/dev/null 2>&1 \
        || die "systemctl could not start lua-protect-activate: systemctl status lua-protect-activate"
    _tries=0
    while [ "$_tries" -lt 3 ] && ! systemctl is-active --quiet lua-protect-activate; do
        _tries=$((_tries + 1))
        sleep 1
    done
    if [ "$_tries" -ge 3 ]; then
        say "WARNING: lua-protect-activate did not stay active after start -- it is"
        say "probably failing to bind port $BACKEND_PORT (a hand-started server there,"
        say "see the earlier warning). Check: journalctl -u lua-protect-activate -n 30 --no-pager"
        say "Continuing anyway: the health checks below show who actually answers."
    fi
    systemctl restart caddy >/dev/null 2>&1 \
        || die "Caddy did not restart: journalctl -u caddy -n 30 --no-pager"
else
    say "No systemd -- running without it (nohup). For production, a unit is better:"
    say "this path is for test/local use only, the processes die on reboot or crash"
    say "and nothing restarts them."
    nohup "$LUAJIT" tools/server.lua run --dir server-data > "$DATA/server.log" 2>&1 &
    nohup caddy run --config "$CADDYFILE" --adapter caddyfile > "$DATA/caddy.log" 2>&1 &
fi

say "Waiting for the server and the certificate to come up..."
wait_url "http://127.0.0.1:$BACKEND_PORT/health" 20 \
    || die "server does not answer on 127.0.0.1:$BACKEND_PORT/health. Check: journalctl -u lua-protect-activate -n 30 --no-pager"
wait_url "https://$HOST:$HTTPS_PORT/health" 180 \
    || die "HTTPS on https://$HOST:$HTTPS_PORT/health does not answer (first certificate issuance can take minutes; Caddy validates over port $HTTP_PORT -- HTTP-01 needs :80, TLS-ALPN-01 needs $HTTPS_PORT reachable from the internet). Check: journalctl -u caddy -n 50 --no-pager; and open ports $HTTPS_PORT and $HTTP_PORT in your provider firewall too"

# ----------------------------------------------------------------- summary
say ""
say "================================================"
say "DONE. Activation URL: https://$HOST:$HTTPS_PORT/activate"
if [ "$HTTP_PORT" != 80 ]; then
    say ""
    say "Note: Caddy's plain-HTTP listener is on port $HTTP_PORT, not 80 (something"
    say "else holds :80 and was left alone). HTTP-01 validation is therefore off the"
    say "table: the certificate came from TLS-ALPN-01 on $HTTPS_PORT, or must come"
    say "from DNS-01 / your own certificate. Free :80 and re-run for HTTP-01."
fi
if [ "$FIRST_SECRET" = "1" ]; then
    say ""
    say "WARNING: a NEW server-data/secret.key was just created."
    say "If the module was built on another machine with its own secret -- copy THAT"
    say "file to server-data/secret.key and restart the service:"
    say "  systemctl restart lua-protect-activate"
fi
say ""
say "Artifact build (from the repo root, on the build machine):"
say "  luajit tools/luaprotect.lua app.lua -o dist/app.lua --preset max \\"
say "      --native-lib native/ox.dll --native-secret server-data/secret.key \\"
say "      --native-cc \"sh native/build-windows.sh\" \\"
say "      --activate-url https://$HOST:$HTTPS_PORT/activate \\"
say "      --activate-sign-key server-data/signer.key ..."
say ""
say "Administration:"
say "  systemctl status lua-protect-activate   # service status"
say "  journalctl -u lua-protect-activate -f   # live server log"
say "  luajit tools/server.lua status          # summary of machines and leases"
