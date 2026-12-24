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
# New in the approval flow: the machine is waiting for an operator, was refused
# on purpose, or its grant was taken away after it had one. `expired` is the
# timed-approval twin of `pending`: an operator let the machine in for N days
# (`approve --days N`) and that subscription has run out.
E_PENDING = "pending"
E_DENIED = "denied"
E_EXPIRED = "expired"

# The longest subscription an operator can grant in one `approve --days`:
# a century is a typo guard, not a business rule.
MAX_SUBSCRIPTION_DAYS = 36500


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
        # The approval flow (ACTIVATION_APPROVE). Three sets and one log:
        #   approvals -- machine ids an operator has let in, mapped to when
        #                that grant runs out (unix time, 0 = never). A plain
        #                `approve` writes 0; `approve --days N` writes a
        #                subscription end, and the handler caps every lease
        #                it mints at that end (see `subscription_end`).
        #   denied    -- machine ids an operator has refused (a grant withdrawn
        #                after the fact moves the id here, so the next start
        #                gets `denied` instead of silently queueing again)
        #   revoked   -- build fingerprints taken away after they worked
        #   requests  -- one entry per machine that ever asked, newest first;
        #                this is the operator's queue
        self.approvals: dict[str, int] = {}
        self.denied: set[str] = set()
        self.revoked: set[str] = set()
        self.requests: dict[str, dict] = {}
        # Honeypot hits, by tag: planted break-glass tags that were presented
        # (docs/anti-ai.md). A hit is detection only -- no lease, no queue
        # entry -- so this log is separate from requests on purpose.
        self.honeypot_hits: dict[str, dict] = {}
        self._load()

    def _load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            self.nonces = {k: int(v) for k, v in data.get("nonces", {}).items()}
            self.machines = {k: int(v) for k, v in data.get("machines", {}).items()}
            # Approvals used to be a bare list of machine ids; since timed
            # subscriptions they are a map id -> expiry (0 = forever). Read
            # both shapes so an existing store.json upgrades in place instead
            # of forgetting every customer it had approved.
            raw_approvals = data.get("approvals", [])
            approvals: dict[str, int] = {}
            if isinstance(raw_approvals, dict):
                for key, value in raw_approvals.items():
                    try:
                        approvals[str(key).lower()] = int(value)
                    except (TypeError, ValueError):
                        continue
            elif isinstance(raw_approvals, list):
                approvals = {str(key).lower(): 0 for key in raw_approvals}
            self.approvals = approvals
            self.denied = set(data.get("denied", []))
            self.revoked = set(data.get("revoked", []))
            self.requests = dict(data.get("requests", {}))
            self.honeypot_hits = {k: dict(v) for k, v in
                                  data.get("honeypots", {}).items()}
        except (OSError, ValueError, TypeError):
            # A corrupt store is not a reason to hand out leases. Start empty and
            # say so: the operator can see it in the log.
            print("activate: ignoring an unreadable store", file=sys.stderr)

    def _save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump({
                "nonces": self.nonces,
                "machines": self.machines,
                "approvals": {k: self.approvals[k] for k in sorted(self.approvals)},
                "denied": sorted(self.denied),
                "revoked": sorted(self.revoked),
                "requests": self.requests,
                "honeypots": self.honeypot_hits,
            }, handle)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------- approvals --
    def note_request(self, hwid: bytes, fingerprint: bytes, tag: bytes,
                     now: int) -> None:
        """Remember that this machine asked, and when it first/last did.

        Kept forever on purpose: "this machine asked three weeks ago and was
        approved" is exactly what an operator needs when a customer writes in.
        The log holds no lease and no secret, only the ids the request already
        carried.
        """
        key = hwid.hex()
        with self.lock:
            entry = self.requests.get(key) or {"first": now, "count": 0}
            entry["last"] = now
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["fp"] = fingerprint.hex()
            entry["tag"] = tag.hex()
            self.requests[key] = entry
            self._save()

    def note_honeypot(self, tag: bytes, hwid: bytes, fingerprint: bytes,
                      now: int) -> None:
        """Remember that a planted canary tag was presented, and by whom.

        The detection half of a honeypot: the lease half never happens (the
        handler refuses before any quota or nonce is spent), so this entry
        is the whole point. Shown in the admin snapshot next to the machine
        queue; kept across restarts like the request log.
        """
        key = tag.hex()
        with self.lock:
            entry = self.honeypot_hits.get(key) or {"first": now, "count": 0}
            entry["last"] = now
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["hwid"] = hwid.hex()
            entry["fp"] = fingerprint.hex()
            self.honeypot_hits[key] = entry
            self._save()

    def decision(self, hwid: bytes, fingerprint: bytes,
                 now: int | None = None) -> str | None:
        """What the approval flow says about this machine, if anything.

        A timed approval (`approve --days N`) whose end has passed answers
        `expired`, not `pending`: the operator *did* decide, and re-running
        `approve --days N` is the renewal. `now` is injectable so the tests
        can stand still while the subscription runs out.
        """
        if now is None:
            now = int(time.time())
        machine, build = hwid.hex(), fingerprint.hex()
        with self.lock:
            if build in self.revoked:
                return E_REVOKED
            if machine in self.denied:
                return E_DENIED
            if machine in self.approvals:
                granted_until = self.approvals[machine]
                if granted_until and granted_until <= now:
                    return E_EXPIRED
                return None            # let in
        return E_PENDING                 # nobody has decided yet

    def subscription_end(self, hwid: bytes) -> int | None:
        """When this machine's grant runs out: a unix time, 0 for "forever",
        or None when the machine was never approved at all.

        The handler caps the lease it is about to mint at this end, so a
        subscription cannot be stretched by asking for a fresh lease one
        second before it lapses: the new lease still dies with the grant.
        """
        with self.lock:
            return self.approvals.get(hwid.hex())

    @staticmethod
    def _subscription_days(days) -> float:
        """Validate an `approve --days` value, or raise ValueError.

        Booleans are ints in Python, so `true` would otherwise become a
        one-day subscription -- the kind of typo a JSON client makes when
        it sends the wrong field entirely.
        """
        if isinstance(days, bool) or not isinstance(days, (int, float)):
            raise ValueError("days wants a positive number of days")
        if days != days or days <= 0 or days > MAX_SUBSCRIPTION_DAYS:
            raise ValueError("days wants a positive number of days")
        return float(days)

    def approve(self, hwid: str, known_only: bool = True, days=None,
                now: int | None = None) -> bool:
        """Let this machine in. Returns False when it never asked.

        `known_only` is the queue workflow ("approve the request I just read");
        an operator who has the id from a support ticket can pre-approve
        instead (`known_only=False`), and the request log then fills in when
        the customer actually runs the build.

        `days` turns the grant into a subscription: it runs out `days` from
        now -- or from the current end, when the machine still has time
        left, so renewing early stacks instead of throwing the paid-for
        days away. Without `days` the grant is for good (0), which also
        clears a subscription an operator no longer wants to time-box.
        """
        if len(hwid) != 32 or hwid.strip("0123456789abcdef"):
            return False
        granted_days = None if days is None else self._subscription_days(days)
        if now is None:
            now = int(time.time())
        with self.lock:
            if known_only and hwid not in self.requests:
                return False
            if granted_days is None:
                granted_until = 0
            else:
                current = self.approvals.get(hwid, 0)
                base = current if current > now else now
                granted_until = base + int(granted_days * 86400)
            self.approvals[hwid] = granted_until
            self.denied.discard(hwid)
            self._save()
            return True

    def deny(self, hwid: str) -> bool:
        with self.lock:
            if hwid not in self.requests:
                return False
            self.denied.add(hwid)
            self.approvals.pop(hwid, None)
            self.machines.pop(hwid, None)
            self._save()
            return True

    def revoke(self, fingerprint: str) -> bool:
        with self.lock:
            self.revoked.add(fingerprint)
            self._save()
            return True

    def unrevoke(self, fingerprint: str) -> bool:
        with self.lock:
            gone = fingerprint in self.revoked
            self.revoked.discard(fingerprint)
            self._save()
            return gone

    def snapshot(self) -> dict:
        with self.lock:
            now = int(time.time())
            return {
                "machines": len(self.machines),
                "nonces": len(self.nonces),
                "approved": len(self.approvals),
                "denied": len(self.denied),
                "revoked": sorted(self.revoked),
                "pending": sorted(set(self.requests)
                                  - set(self.approvals) - self.denied),
                # Timed approvals (`approve --days`): every approved machine
                # with when its grant runs out (0 = forever), and the ones
                # already past it -- the renewal queue beside the new queue.
                "subscriptions": dict(self.approvals),
                "expired": sorted(k for k, until in self.approvals.items()
                                  if until and until <= now),
                "requests": {k: dict(v) for k, v in self.requests.items()},
                "honeypots": {k: dict(v) for k, v in self.honeypot_hits.items()},
            }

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
        # Honeypot tags: canary tags planted in decoy paperwork by builds
        # (--honeypot; the builder prints the tag to register). Presenting
        # one is logged in the store's honeypot log and refused exactly like
        # a denied machine -- no lease, no queue entry, and no reply that
        # tells the presenter the tag was planted. Same shape as the deny
        # list: comma separated 16-hex tags, empty means nothing planted.
        self.honeypots = set()
        for item in (os.environ.get("ACTIVATION_HONEYPOT_TAGS") or "").split(","):
            item = item.strip().lower()
            if not item:
                continue
            if len(item) != 16 or item.strip("0123456789abcdef"):
                raise SystemExit("activate: ACTIVATION_HONEYPOT_TAGS wants 16-hex "
                                 "tags, got %r" % item)
            self.honeypots.add(item)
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
        # ------------------------------------------------------- approvals --
        # "approve" turns every new machine into a request an operator has to
        # answer; "open" is the old behaviour (the HMAC, quota and deny list
        # decide). Named `open` rather than `off` so the log line reads as what
        # it is.
        self.approve = os.environ.get("ACTIVATION_APPROVE", "open").lower() in (
            "1", "true", "yes", "on", "approve")
        self._start_revocation_watch()
        # The admin API listens on its own socket, and that socket may only be
        # loopback: the contract for it is the same plain HTTP as the public
        # one, so "reachable from the internet" would mean "admin token over
        # cleartext". The check is on the address, not on a header, because a
        # header is what a proxy on another host would set for you.
        self.admin_enabled = os.environ.get("ACTIVATION_ADMIN", "").lower() in (
            "1", "true", "yes", "on")
        self.admin_token = None
        self.admin_host = os.environ.get("ACTIVATION_ADMIN_HOST", "127.0.0.1")
        self.admin_port = int(os.environ.get("ACTIVATION_ADMIN_PORT", "8081"))
        if self.admin_enabled:
            token = os.environ.get("ACTIVATION_ADMIN_TOKEN", "")
            if not token:
                raise SystemExit(
                    "activate: ACTIVATION_ADMIN=1 needs ACTIVATION_ADMIN_TOKEN "
                    "(use a long random string, e.g. `head -c 32 /dev/urandom | "
                    "base64`)")
            if len(token) < 16:
                raise SystemExit("activate: ACTIVATION_ADMIN_TOKEN is too short; "
                                 "16 characters is the floor, 32+ is the point")
            self.admin_token = token.encode("utf-8")
            if self.admin_host not in ("127.0.0.1", "::1", "localhost"):
                raise SystemExit(
                    "activate: ACTIVATION_ADMIN_HOST must be a loopback address "
                    "(127.0.0.1 or ::1), not %r: the admin token is a bearer "
                    "token and this endpoint speaks plain HTTP" % self.admin_host)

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

        # --online-payload (launcher mode): per-build payload blobs, handed
        # out by POST /payload after the same lease checks /activate runs.
        # The builder writes one file per build, named by its fingerprint;
        # the artifact ships none of it. Unset means /payload answers
        # error=unavailable; set-but-missing stops the process here, at
        # startup, instead of at the first customer's first start.
        self.payloads_dir = os.environ.get("ACTIVATION_PAYLOADS")
        if self.payloads_dir is not None and \
                not os.path.isdir(self.payloads_dir):
            raise SystemExit("activate: ACTIVATION_PAYLOADS %s is not a "
                             "directory" % self.payloads_dir)


    # The revocation file exists so that the one thing an operator has to be
    # able to do *right now* -- pull a build -- does not require the admin port,
    # a token in an environment, or a restart. Touch the file, the watcher picks
    # it up within a second, and the next request is refused.
    #
    # It is a *second* source, not the only one: revocations made through the
    # admin API live in the store. The effective list is the union, so a build
    # can be pulled either way and neither source can quietly undo the other.
    def _start_revocation_watch(self) -> None:
        path = os.environ.get("ACTIVATION_REVOKE_FILE")
        self.revoke_file = path
        self.file_revoked: set[str] = set()
        self._revoke_stamp = None
        if not path:
            return
        self.file_revoked = _read_revocations(path)
        try:
            self._revoke_stamp = os.stat(path).st_mtime_ns
        except OSError:
            self._revoke_stamp = None

        def loop():
            while True:
                time.sleep(1.0)
                try:
                    stamp = os.stat(path).st_mtime_ns
                except OSError:
                    # The file may be being rewritten (rename is atomic, but an
                    # editor may truncate first). Keep the last good set.
                    continue
                if stamp == self._revoke_stamp:
                    continue
                self._revoke_stamp = stamp
                found = _read_revocations(path)
                if found != self.file_revoked:
                    self.file_revoked = found
                    print("activate: revocation file: %d build(s) revoked"
                          % len(found), file=sys.stderr)

        threading.Thread(target=loop, name="revocations", daemon=True).start()

    def is_revoked(self, fingerprint_hex: str) -> bool:
        return (fingerprint_hex in self.file_revoked
                or fingerprint_hex in self.store.revoked)



def _read_revocations(path: str) -> set[str]:
    """One fingerprint per line, `#` comments. Empty or missing is no revocations."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except FileNotFoundError:
        return set()
    except OSError as bad:
        print("activate: cannot read %s: %s" % (path, bad.strerror or bad),
              file=sys.stderr)
        return set()
    out = set()
    for line in lines:
        item = line.split("#", 1)[0].strip().lower()
        if not item:
            continue
        if len(item) != 16 or item.strip("0123456789abcdef"):
            print("activate: %s: ignoring %r (16 hex digits expected)"
                  % (path, item), file=sys.stderr)
            continue
        out.add(item)
    return out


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

    def _reply_bytes(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _payload_blob(self, build: str):
        # The blob for one fingerprint, or None when this server cannot
        # serve it (no directory configured, or no file for the build).
        # Read per request on purpose: swapping a build's blob is then a
        # file copy, not a restart, and a revoked build's file can simply
        # be deleted.
        if not self.config.payloads_dir:
            return None
        try:
            with open(os.path.join(self.config.payloads_dir,
                                   build + ".bin"), "rb") as handle:
                return handle.read()
        except OSError:
            return None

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
        if self.path not in ("/activate", "/payload"):
            self._reply(404, PREFIX.decode() + " error=not-found")
            return
        want_payload = self.path == "/payload"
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

        build = request["fingerprint"].hex()
        # Revoked builds: the env list, the file, and the admin API all answer
        # the same question. Checked before the store so a revoked build cannot
        # burn a nonce or a machine slot.
        if build in cfg.deny or cfg.is_revoked(build):
            self._reply(403, PREFIX.decode() + " error=" + E_REVOKED)
            return

        # Honeypot tags: a planted break-glass tag presented as a request
        # tag. Logged, then refused exactly like a denied machine -- that is
        # the reply every refused presenter gets, so the response teaches
        # nothing about which tags are canaries. Before the queue, a nonce
        # or a machine slot is touched.
        if request["tag"].hex() in cfg.honeypots:
            cfg.store.note_honeypot(request["tag"], request["hwid"],
                                    request["fingerprint"], now)
            self._reply(403, PREFIX.decode() + " error=" + E_DENIED)
            return

        # The approval flow: every machine an operator has not let in is a
        # request, not a lease. Logged whether or not it is approved, so the
        # operator can see who is waiting; the log holds ids, never a lease.
        cfg.store.note_request(request["hwid"], request["fingerprint"],
                               request["tag"], now)
        if cfg.approve:
            verdict = cfg.store.decision(request["hwid"], request["fingerprint"], now)
            if verdict:
                self._reply(403, PREFIX.decode() + " error=" + verdict)
                return
        else:
            # Open mode still honours a per-machine refusal made through the
            # admin API: an operator who denied one machine meant it, and a
            # timed grant (`approve --days`) that has run out is a refusal
            # with a date on it -- open mode must not quietly un-expire it.
            verdict = cfg.store.decision(request["hwid"], request["fingerprint"], now)
            if verdict in (E_DENIED, E_REVOKED, E_EXPIRED):
                self._reply(403, PREFIX.decode() + " error=" + verdict)
                return

        # Launcher mode (/payload): the blob must exist before a nonce or a
        # machine slot is spent on it, so a missing build file answers
        # unavailable instead of burning the customer's quota on a refusal.
        blob = None
        if want_payload:
            blob = self._payload_blob(build)
            if blob is None:
                self._reply(403, PREFIX.decode() + " error=unavailable")
                return

        error = cfg.store.accept(request["nonce"], request["hwid"],
                                 cfg.max_machines, now)
        if error:
            self._reply(403, PREFIX.decode() + " error=" + error)
            return

        expires = now + int(cfg.days * 86400)
        # A subscription caps the lease: without the cap, one request a
        # second before the grant lapses would mint a full-length lease and
        # the subscription would only ever end for stingy customers.
        subscription_end = cfg.store.subscription_end(request["hwid"])
        if subscription_end and subscription_end < expires:
            expires = subscription_end
        lease = issue_lease(cfg.secret, request["tag"], request["fingerprint"],
                            request["hwid"], request["nonce"], expires)
        # 140 bytes when a signer key is configured, 76 otherwise: a build
        # without the public key ignores the tail, a build with one demands it.
        if cfg.signer:
            lease = sign_lease(cfg.signer, lease)
        if want_payload:
            # First line is the ordinary lease line (the artifact parses it
            # exactly like /activate does); everything after the newline is
            # the packed payload blob for the module to mount.
            line = (PREFIX.decode() + " lease=" + lease.hex()).encode("ascii")
            self._reply_bytes(200, line + b"\n" + blob)
            return
        self._reply(200, PREFIX.decode() + " lease=" + lease.hex())


class AdminHandler(BaseHTTPRequestHandler):
    """The operator's API, on its own listener.

    Three locks, and they are independent on purpose:

      1. the socket binds a loopback address, so a packet from another host has
         no route to it at all;
      2. the peer address is checked again per request, so a proxy or an SSH
         forward that does reach the socket still has to look like loopback --
         and a forward from another host does not;
      3. a bearer token, compared in constant time, because loopback is shared
         by every account on the box.

    Token without loopback, or loopback without token, is a deployment mistake;
    the process refuses to start rather than be half-guarded.
    """

    config: Config = None            # set by main()

    def log_message(self, fmt, *args):      # noqa: N802 - http.server spells it this way
        # Never log the token, and never the body: the body carries machine ids.
        sys.stderr.write("activate-admin: %s %s\n" % (self.address_string(), fmt % args))

    def _json(self, code: int, payload) -> None:
        body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _guard(self) -> bool:
        """True when the caller may proceed; otherwise the reply is already out."""
        peer = self.client_address[0]
        if peer not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            # Reachable only through a forward someone set up. Refuse without a
            # hint: an attacker learns nothing, an operator sees it in the log.
            self._json(403, {"error": "loopback only"})
            return False
        # The peer address is what the kernel says, and the socket is bound to
        # loopback; the Host header is what the caller *claims*. They agree only
        # when the request was addressed to this machine. A proxy that terminates
        # outside and forwards in keeps its own Host, and that is exactly the
        # shape that must not reach an admin token.
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            self._json(403, {"error": "loopback host only"})
            return False
        header = self.headers.get("Authorization", "")
        given = header[7:] if header.startswith("Bearer ") else ""
        if not given or not hmac.compare_digest(given.encode("utf-8", "replace"),
                                                self.config.admin_token):
            self._json(401, {"error": "bad or missing token"})
            return False
        return True

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 65536:
            return {}
        try:
            data = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def do_GET(self):                        # noqa: N802 - http.server API
        if not self._guard():
            return
        store = self.config.store
        path = self.path.split("?")[0]
        if path == "/admin/status":
            snap = store.snapshot()
            snap["approve_mode"] = self.config.approve
            snap["signing"] = bool(self.config.signer)
            snap["lease_days"] = self.config.days
            snap["max_machines"] = self.config.max_machines
            snap["revoke_file"] = self.config.revoke_file
            self._json(200, snap)
            return
        if path == "/admin/requests":
            self._json(200, {"requests": store.snapshot()["requests"]})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):                       # noqa: N802 - http.server API
        if not self._guard():
            return
        store = self.config.store
        path = self.path.split("?")[0]
        body = self._body()
        if path == "/admin/approve":
            machine = str(body.get("hwid", "")).lower()
            # "force" pre-approves an id the operator has out of band (a
            # ticket), so the customer does not have to fail once first.
            known_only = not bool(body.get("force"))
            # "days" makes it a subscription instead of a forever grant:
            # the lease cap and the `expired` refusal above do the rest.
            days = body.get("days")
            try:
                granted = store.approve(machine, known_only=known_only, days=days)
            except ValueError as bad:
                self._json(400, {"error": str(bad)})
                return
            if not granted:
                self._json(404, {"error": "no such machine id in the request log "
                                          "(send \"force\": true to pre-approve)"})
                return
            # 0 in the store means "forever"; JSON null says the same thing
            # to a reader without the store format in their head.
            granted_until = store.approvals.get(machine, 0) or None
            print("activate: approved %s%s" % (
                machine[:16],
                "" if granted_until is None else " until %d" % granted_until),
                file=sys.stderr)
            reply = {"approved": machine, "expires": granted_until}
            if days is not None:
                reply["days"] = days
            self._json(200, reply)
            return
        if path == "/admin/deny":
            machine = str(body.get("hwid", "")).lower()
            if not store.deny(machine):
                self._json(404, {"error": "no such machine id in the request log"})
                return
            print("activate: denied %s" % machine[:16], file=sys.stderr)
            self._json(200, {"denied": machine})
            return
        if path == "/admin/revoke":
            build = str(body.get("fp", "")).lower()
            if len(build) != 16 or build.strip("0123456789abcdef"):
                self._json(400, {"error": "fp wants 16 hex digits"})
                return
            store.revoke(build)
            print("activate: revoked build %s" % build, file=sys.stderr)
            self._json(200, {"revoked": build})
            return
        if path == "/admin/unrevoke":
            build = str(body.get("fp", "")).lower()
            if len(build) != 16 or build.strip("0123456789abcdef"):
                self._json(400, {"error": "fp wants 16 hex digits"})
                return
            was = store.unrevoke(build)
            print("activate: unrevoked build %s" % build, file=sys.stderr)
            self._json(200, {"unrevoked": build, "was_revoked": was})
            return
        self._json(404, {"error": "not found"})


class LoopbackServer(ThreadingHTTPServer):
    """A server bound to one loopback address, not to every interface.

    ``HTTPServer`` calls ``bind()`` with ``('', 8081)`` for an IPv4 host, which
    listens on 0.0.0.0 -- the admin port would be reachable from the network
    even though the address in the environment says 127.0.0.1. Rebinding to the
    exact address is the difference between "configured loopback" and "actually
    loopback"; the peer check below covers the case where something forwards to
    the socket anyway.
    """

    def server_bind(self):                   # noqa: N802 - http.server API
        import socket as _socket
        self.socket.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name = "activate-admin"
        self.server_port = self.server_address[1]

    def verify_request(self, request, client_address):   # noqa: N802
        return client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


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
            "activate: pick another port (e.g. ACTIVATION_PORT=%d) and let "
            "your proxy point at it"
            % (config.host, config.port, busy.strerror or busy,
               18081 if config.port == 18080 else 18080))
    admin = None
    if config.admin_enabled:
        AdminHandler.config = config
        try:
            admin = LoopbackServer((config.admin_host, config.admin_port),
                                   AdminHandler)
        except OSError as busy:
            raise SystemExit("activate: cannot listen on admin %s:%d: %s"
                             % (config.admin_host, config.admin_port,
                                busy.strerror or busy))
        threading.Thread(target=admin.serve_forever, name="admin",
                         daemon=True).start()
        print("activate: admin API on http://%s:%d (loopback + token only)"
              % (config.admin_host, config.admin_port), file=sys.stderr)

    print("activate: listening on %s:%d, leases %s day(s), %s machine limit, "
          "approval %s"
          % (config.host, config.port, config.days,
             config.max_machines or "no",
             "required" if config.approve else "open"),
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
