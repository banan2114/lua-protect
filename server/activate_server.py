#!/usr/bin/env python3
"""Activation backend for lua-protect leases.

One HTTP endpoint, no dependencies outside the standard library. It speaks the
wire contract from docs/activation.md exactly: one ASCII line in, one line out.

    request   LPACT1 hwid=<32 hex> fp=<16 hex> nonce=<16 hex> tag=<16 hex> now=<unix>
    reply     LPACT1 lease=<152 hex>          (200)
    refusal   LPACT1 error=<reason>           (403; no `lease=`, so the artifact
                                              falls back to its cache)

Why this exists next to tools/activate.lua: that file is one function that mints
a lease, and the docs say so. A deployment needs the four things it does not do --
a machine quota, replay defence across workers, its own clock, and a secret that
is not a file in the repo. Those are here, and the lease bytes are produced by
the same arithmetic the module verifies, so the two cannot drift.

    ACTIVATION_SECRET=/run/secrets/secret.key python3 server/activate_server.py

Standard library only on purpose: the thing that guards your releases should not
need a lockfile.
"""

import hashlib
import hmac
import json
import os
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = b"LPACT1"
LEASE_LEN = 76
SIGNED_LEASE_LEN = LEASE_LEN + 64
ACTIVATION_LABEL = b"LP1-activate"

# Errors the artifact understands. The string is for your logs; the artifact only
# cares that the line has no `lease=`.
E_REPLAY = "replay"
E_QUOTA = "quota"
E_CLOCK = "clock"
E_MALFORMED = "malformed"
E_REVOKED = "revoked"
E_RATE = "rate"
E_SECRET = "secret"


def activation_key(secret: bytes, tag: bytes) -> bytes:
    """K = sha256(secret || "LP1-activate" || tag), the module's own derivation."""
    return hashlib.sha256(secret + ACTIVATION_LABEL + tag).digest()


def issue_lease(secret: bytes, tag: bytes, fingerprint: bytes, hwid: bytes,
                nonce: bytes, expires: int, not_before: int = 0) -> bytes:
    """Build the 76-byte lease: LA1 | flags | expires | nbf | fp | hwid | nonce | MAC."""
    if not (len(tag) == 8 and len(fingerprint) == 8 and len(hwid) == 16 and len(nonce) == 8):
        raise ValueError("lease fields have the wrong sizes")
    body = (b"LA1" + b"\x00" + struct.pack("<II", expires & 0xFFFFFFFF, not_before & 0xFFFFFFFF)
            + fingerprint + hwid + nonce)
    assert len(body) == 44, len(body)
    return body + hmac.new(activation_key(secret, tag), body, hashlib.sha256).digest()


# --------------------------------------------------------------- Ed25519ph
# A build made with --activate-sign-key refuses a lease that carries only the
# HMAC: it checks 64 more bytes with the issuer's public key, so the backend has
# to mint them. This is Ed25519ph (RFC 8032 5.1) over the 76-byte lease, in
# plain Python because the server is standard library only on purpose.
#
# It is not constant-time, and it does not need to be: signing happens here,
# where the only secret is the issuer key and the messages are the leases this
# process just built -- there is no attacker-chosen input to time.

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRTM1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _recover_x(y: int, sign: int):
    """The x that goes with y, or None when y is not on the curve."""
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRTM1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = 4 * _inv(5) % _P
_BX = _recover_x(_BY, 0)
_BASE = (_BX, _BY, 1, _BX * _BY % _P)


def _point_add(p, q):
    """Extended coordinates, the same formula the module uses."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = p[3] * q[3] * 2 * _D % _P
    d = p[2] * q[2] * 2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, g * f % _P, e * h % _P)


def _scalarmult(point, scalar: int):
    result = (0, 1, 1, 0)
    for bit in reversed(range(scalar.bit_length())):
        result = _point_add(result, result)
        if (scalar >> bit) & 1:
            result = _point_add(result, point)
    return result


def _encode(point) -> bytes:
    x, y, z, _ = point
    zi = _inv(z)
    x, y = x * zi % _P, y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _expand(seed: bytes):
    digest = hashlib.sha512(seed).digest()
    a = bytearray(digest[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little"), digest[32:]


def signer_public(seed: bytes) -> bytes:
    """The 32 bytes a build compiles in (OX_BUILD_ED_PUB)."""
    if len(seed) != 32:
        raise ValueError("signer seed must be 32 bytes")
    scalar, _ = _expand(seed)
    return _encode(_scalarmult(_BASE, scalar))


DOM2 = b"SigEd25519 no Ed25519 collisions" + bytes([1, 0])   # phflag=1, len(ctx)=0


def sign_lease(seed: bytes, lease: bytes) -> bytes:
    """Return the 140-byte signed lease: the 76 bytes plus the signature."""
    scalar, prefix = _expand(seed)
    public = _encode(_scalarmult(_BASE, scalar))
    prehash = hashlib.sha512(lease).digest()
    r = int.from_bytes(hashlib.sha512(DOM2 + prefix + prehash).digest(), "little") % _L
    encoded_r = _encode(_scalarmult(_BASE, r))
    k = int.from_bytes(hashlib.sha512(DOM2 + encoded_r + public + prehash).digest(),
                       "little") % _L
    s = (k * scalar + r) % _L
    return lease + encoded_r + s.to_bytes(32, "little")


def _decode_point(encoded: bytes):
    if len(encoded) != 32:
        return None
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _encode_point(p) -> bytes:
    return _encode(p)


def verify_signature(public: bytes, message: bytes, signature: bytes) -> bool:
    """Check one signed lease. Here so the server's own tests can round trip
    what it mints; the module does the same check in C at run time."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decode_point(public)
    if a is None:
        return False
    r_bytes, s_bytes = signature[:32], signature[32:]
    s_int = int.from_bytes(s_bytes, "little")
    if s_int >= _L:
        return False
    prehash = hashlib.sha512(message).digest()
    k = int.from_bytes(hashlib.sha512(DOM2 + r_bytes + public + prehash).digest(),
                       "little") % _L
    lhs = _scalarmult(_BASE, s_int)
    rhs = _point_add(_scalarmult(a, k), _decode_point(r_bytes) or (0, 1, 1, 0))
    return _encode_point(lhs) == _encode_point(rhs)


def parse_request(line: bytes):
    """Parse one request line. Returns a dict, or raises ValueError."""
    try:
        text = line.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValueError(E_MALFORMED)
    parts = text.split()
    if len(parts) != 6 or parts[0] != PREFIX.decode():
        raise ValueError(E_MALFORMED)
    fields = {}
    for item in parts[1:]:
        key, _, value = item.partition("=")
        fields[key] = value

    def raw(name, size):
        value = fields.get(name)
        if value is None or len(value) != size * 2:
            raise ValueError(E_MALFORMED)
        try:
            return bytes.fromhex(value)
        except ValueError:
            raise ValueError(E_MALFORMED)

    try:
        now = int(fields["now"])
    except (KeyError, ValueError):
        raise ValueError(E_MALFORMED)
    return {
        "hwid": raw("hwid", 16),
        "fingerprint": raw("fp", 8),
        "nonce": raw("nonce", 8),
        "tag": raw("tag", 8),
        "now": now,
    }


class Store:
    """Machine quota + replay window.

    Both live behind one lock in memory and are mirrored to a JSON file. That is
    enough for one process; a deployment with several replicas wants a shared
    store (Redis, a table) with the same two operations, not a different
    contract: `seen(nonce)` must answer "this nonce was accepted before", and
    `machines(hwid)` must answer "how many live leases has this machine".
    """

    def __init__(self, path: str | None, window: int):
        self.path = path
        self.window = window
        self.lock = threading.Lock()
        self.nonces: dict[str, int] = {}
        self.machines: dict[str, int] = {}
        self._load()

    def _load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            self.nonces = {k: int(v) for k, v in data.get("nonces", {}).items()}
            self.machines = {k: int(v) for k, v in data.get("machines", {}).items()}
        except (OSError, ValueError):
            # A corrupt store is not a reason to hand out leases. Start empty and
            # say so: the operator can see it in the log.
            print("activate: ignoring an unreadable store", file=sys.stderr)

    def _save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump({"nonces": self.nonces, "machines": self.machines}, handle)
        os.replace(tmp, self.path)

    def accept(self, nonce: bytes, hwid: bytes, limit: int, now: int) -> str | None:
        """Record an accepted nonce. Returns an error string or None."""
        key = nonce.hex()
        machine = hwid.hex()
        with self.lock:
            for old in [k for k, stamp in self.nonces.items() if stamp <= now - self.window]:
                del self.nonces[old]
            if key in self.nonces:
                return E_REPLAY
            live = self.machines.get(machine, 0)
            if limit and machine not in self.machines and len(self.machines) >= limit:
                return E_QUOTA
            self.nonces[key] = now
            self.machines[machine] = live + 1
            self._save()
        return None


class Limiter:
    """Token bucket per client address.

    Not a security boundary -- a client can change address -- but the endpoint
    is unauthenticated by design (the artifact cannot keep a secret), so the
    only thing standing between it and a loop that spends the machine quota is
    a limit. Idle buckets are dropped, so the dict follows real traffic, not
    the number of addresses ever seen.
    """

    def __init__(self, rate: float, burst: int):
        self.rate = max(rate, 0.0)
        self.burst = max(burst, 1)
        self.lock = threading.Lock()
        self.buckets: dict[str, tuple[float, float]] = {}

    def allow(self, who: str, now: float) -> bool:
        if self.rate <= 0:
            return True
        with self.lock:
            tokens, stamp = self.buckets.get(who, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + (now - stamp) * self.rate)
            if tokens < 1.0:
                self.buckets[who] = (tokens, now)
                return False
            self.buckets[who] = (tokens - 1.0, now)
            if len(self.buckets) > 4096:
                for old in [k for k, (_, t) in self.buckets.items()
                            if now - t > 60]:
                    del self.buckets[old]
            return True


class Config:
    def __init__(self):
        secret_path = os.environ.get("ACTIVATION_SECRET")
        if not secret_path:
            raise SystemExit("activate: set ACTIVATION_SECRET to the 32-byte key file")
        try:
            with open(secret_path, "rb") as handle:
                self.secret = handle.read()
        except OSError as bad:
            # A unit file usually points at the key by path, and the common
            # mistake is a key root can read but the service user cannot.
            raise SystemExit("activate: cannot read ACTIVATION_SECRET %s: %s"
                             % (secret_path, bad.strerror or bad))
        if len(self.secret) != 32:
            raise SystemExit("activate: the secret must be exactly 32 bytes")
        self.days = float(os.environ.get("ACTIVATION_DAYS", "1"))
        self.max_skew = int(os.environ.get("ACTIVATION_SKEW", "900"))
        self.max_machines = int(os.environ.get("ACTIVATION_MAX_MACHINES", "0"))
        # Revoking one build: its fingerprint is in every request, so a deny
        # list is the cheapest form of revocation the protocol allows. Comma
        # separated 16-hex fingerprints; empty means nothing is revoked.
        self.deny = set()
        for item in (os.environ.get("ACTIVATION_DENY_FP") or "").split(","):
            item = item.strip().lower()
            if not item:
                continue
            if len(item) != 16 or item.strip("0123456789abcdef"):
                raise SystemExit("activate: ACTIVATION_DENY_FP wants 16-hex "
                                 "fingerprints, got %r" % item)
            self.deny.add(item)
        # Requests per second per client address. A lease is minted once per
        # program start, so anything near this is a script; the limit is here so
        # that one client cannot spend the machine quota or the CPU.
        self.rate = float(os.environ.get("ACTIVATION_RATE", "5"))
        self.burst = int(os.environ.get("ACTIVATION_BURST", "20"))
        # 8080 is nginx's on most boxes, so both halves are settable; the default
        # host stays 0.0.0.0 because the process usually runs in a container or
        # behind a proxy on the same host.
        self.host = os.environ.get("ACTIVATION_HOST", "0.0.0.0")
        self.port = int(os.environ.get("ACTIVATION_PORT", "8080"))
        store_path = os.environ.get("ACTIVATION_STORE")
        if store_path:
            folder = os.path.dirname(os.path.abspath(store_path))
            if not os.path.isdir(folder):
                raise SystemExit("activate: no directory for ACTIVATION_STORE: %s"
                                 % folder)
            if not os.access(folder, os.W_OK):
                raise SystemExit("activate: ACTIVATION_STORE directory is not "
                                 "writable: %s" % folder)
        # A replay window shorter than the lease is a hole: every request is
        # stamped with a fresh expiry, so a captured request line replayed after
        # the window closes mints a brand-new lease. The default therefore
        # follows the lease, and a smaller explicit value is raised to it with a
        # warning -- silently accepting the smaller number is how this went
        # unnoticed the first time.
        lease_seconds = int(self.days * 86400)
        window = int(os.environ.get("ACTIVATION_NONCE_WINDOW", str(lease_seconds)))
        if 0 < window < lease_seconds:
            print("activate: ACTIVATION_NONCE_WINDOW=%d is shorter than the %d s lease; "
                  "using %d" % (window, lease_seconds, lease_seconds), file=sys.stderr)
            window = lease_seconds
        self.store = Store(store_path, window)
        self.limiter = Limiter(self.rate, self.burst)
        # The issuer key, when the builds were made with --activate-sign-key.
        # Without it a signed build gets a 76-byte lease and refuses it (-2),
        # which reads at the user's end as "damaged payload"; so the key is
        # read at startup and a bad one stops the process here.
        self.signer = None
        signer_path = os.environ.get("ACTIVATION_SIGN_KEY")
        if signer_path:
            try:
                with open(signer_path, "rb") as handle:
                    seed = handle.read()
            except OSError as bad:
                raise SystemExit("activate: cannot read ACTIVATION_SIGN_KEY %s: %s"
                                 % (signer_path, bad.strerror or bad))
            seed = seed.strip()
            if len(seed) == 64:
                try:
                    seed = bytes.fromhex(seed.decode("ascii"))
                except (ValueError, UnicodeDecodeError):
                    raise SystemExit("activate: ACTIVATION_SIGN_KEY is neither "
                                     "32 raw bytes nor 64 hex digits")
            if len(seed) != 32:
                raise SystemExit("activate: the signer key must be 32 bytes")
            self.signer = seed
            print("activate: signing leases with key %s"
                  % signer_public(seed).hex()[:16], file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    config: Config = None            # set by main()

    def log_message(self, fmt, *args):      # noqa: N802 - the base class spells it this way
        # Never log the body: it carries the hwid, and the reply carries a lease.
        sys.stderr.write("activate: %s %s\n" % (self.address_string(), fmt % args))

    def _reply(self, code: int, line: str):
        body = (line + "\n").encode("ascii")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=ascii")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):                        # noqa: N802 - http.server API
        # For the container healthcheck and for a load balancer. It answers only
        # that the process is up: no secret, no store contents, no version.
        if self.path == "/health":
            self._reply(200, "ok")
        else:
            self._reply(404, "not-found")

    def do_POST(self):                       # noqa: N802 - http.server API
        if not self.config.limiter.allow(self.client_address[0], time.monotonic()):
            self._reply(429, PREFIX.decode() + " error=" + E_RATE)
            return
        if self.path != "/activate":
            self._reply(404, PREFIX.decode() + " error=not-found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 4096:
            self._reply(400, PREFIX.decode() + " error=" + E_MALFORMED)
            return
        try:
            request = parse_request(self.rfile.read(length))
        except ValueError as bad:
            self._reply(403, PREFIX.decode() + " error=" + str(bad))
            return

        cfg = self.config
        now = int(time.time())
        # The clock in the request is the artifact's, and it can be moved. It is
        # only good enough to reject a wildly wrong one; the lease lifetime is
        # counted from the server's own clock.
        if abs(request["now"] - now) > cfg.max_skew:
            self._reply(403, PREFIX.decode() + " error=" + E_CLOCK)
            return

        if request["fingerprint"].hex() in cfg.deny:
            # Revoked build. Checked before the store so a revoked build cannot
            # burn a nonce or a machine slot.
            self._reply(403, PREFIX.decode() + " error=" + E_REVOKED)
            return

        error = cfg.store.accept(request["nonce"], request["hwid"],
                                 cfg.max_machines, now)
        if error:
            self._reply(403, PREFIX.decode() + " error=" + error)
            return

        expires = now + int(cfg.days * 86400)
        lease = issue_lease(cfg.secret, request["tag"], request["fingerprint"],
                            request["hwid"], request["nonce"], expires)
        # 140 bytes when a signer key is configured, 76 otherwise: a build
        # without the public key ignores the tail, a build with one demands it.
        if cfg.signer:
            lease = sign_lease(cfg.signer, lease)
        self._reply(200, PREFIX.decode() + " lease=" + lease.hex())


def main():
    config = Config()
    Handler.config = config
    try:
        server = ThreadingHTTPServer((config.host, config.port), Handler)
    except OSError as busy:
        # The default port, 8080, is nginx's on a great many machines. Say so
        # instead of printing a traceback nobody can act on.
        raise SystemExit(
            "activate: cannot listen on %s:%d: %s\n"
            "activate: pick another port, e.g. ACTIVATION_PORT=18080, and let "
            "nginx proxy to it"
            % (config.host, config.port, busy.strerror or busy))
    print("activate: listening on %s:%d, leases %s day(s), %s machine limit"
          % (config.host, config.port, config.days, config.max_machines or "no"),
          file=sys.stderr)
    if config.host not in ("127.0.0.1", "localhost", "::1"):
        print("activate: reachable from other hosts -- terminate TLS in front",
              file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
