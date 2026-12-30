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
import math
import os
import shutil
import signal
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
    """Parse one LPACT1 request line. Returns a dict, or raises ValueError.

    As strict as `parse_request2`: exactly these five fields, each once, each
    at its length.
    """
    try:
        text = line.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValueError(E_MALFORMED)
    parts = text.split()
    if len(parts) != 6 or parts[0] != PREFIX.decode():
        raise ValueError(E_MALFORMED)
    fields = {}
    for item in parts[1:]:
        key, sep, value = item.partition("=")
        if not sep or key in fields:
            raise ValueError(E_MALFORMED)
        fields[key] = value
    if set(fields) != {"hwid", "fp", "nonce", "tag", "now"}:
        raise ValueError(E_MALFORMED)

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


class StoreCorrupt(RuntimeError):
    """The store file exists but is not a store.

    Raised instead of starting with an empty store (see `Store._load`): an
    empty store forgets the deny/revoke lists and the replay window, so a
    revoked build would lease again and a captured request could be replayed.
    `path` is the broken file, `copy_path` the quarantine copy of it (None
    when even the copy failed, e.g. an unreadable file), `reason` why it is
    considered broken. `main()` turns this into stderr + exit 1.
    """

    def __init__(self, path: str, copy_path: str | None, reason: str,
                 hint: str | None = None):
        self.path = path
        self.copy_path = copy_path
        self.reason = reason
        # What the operator should do about it, when the file is not the
        # snapshot (the replay log has no `.bak` to restore).
        self.hint = hint
        super().__init__("store %s is unreadable (%s); a copy is at %s"
                         % (path, reason, copy_path or "(none: the copy failed)"))


def _store_fatal(broken: StoreCorrupt) -> str:
    """What the operator sees when the store cannot be read."""
    lines = ["activate: FATAL: the store %s is unreadable: %s"
             % (broken.path, broken.reason)]
    if broken.copy_path:
        lines.append("activate: FATAL: a byte-for-byte copy is at %s -- the "
                     "original was not touched" % broken.copy_path)
    lines.append("activate: FATAL: refusing to start empty: that forgets the "
                 "deny/revoke lists and the replay window, so a revoked build "
                 "would lease again.")
    lines.append(broken.hint or
                 "activate: restore it from %s.bak, or delete the broken file "
                 "to start empty on purpose." % broken.path)
    return "\n".join(lines)


def _fsync_dir(folder: str) -> None:
    """Make a rename in `folder` durable. Best effort: not every platform or
    filesystem lets a directory be fsynced, and failing to is no reason to
    refuse the write that already happened."""
    try:
        handle = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(handle)
    except OSError:
        return
    finally:
        os.close(handle)


# ------------------------------------------------------- what a store holds --
# `_save` writes seven fields, and `_load` accepts exactly their shapes. A
# field that is present and wrong stops the server (`_corrupt`) instead of
# being coerced into something plausible, because the plausible version is
# often a *weaker* store with no word said: `denied` read as a string becomes a
# set of single characters, no real fingerprint matches, and a revoked build
# leases again. A field that is simply absent still defaults to empty -- an
# older store may predate one -- but absent is not the same as wrong.


def _shape_int(value) -> bool:
    """A JSON integer. `true`/`false` are ints in Python and are not one.

    Neither is a float (`1e9` parses as one) or a numeric string: `_save`
    writes plain ints, so anything else came from something that is not us.
    """
    return isinstance(value, int) and not isinstance(value, bool)


def _shape_counts(data, field) -> dict:
    """`field` is {str: int}: nonces (nonce -> when), machines (id -> count)."""
    raw = data.get(field, {})
    if not isinstance(raw, dict):
        raise ValueError("%s is %s, not an object"
                         % (field, type(raw).__name__))
    for key, value in raw.items():
        if not _shape_int(value):
            raise ValueError("%s[%s] is %s, not an integer"
                             % (field, key, type(value).__name__))
    return dict(raw)


def _shape_names(data, field) -> set:
    """`field` is [str] -- denied machine ids, revoked build fingerprints."""
    raw = data.get(field, [])
    if not isinstance(raw, list):
        raise ValueError("%s is %s, not a list" % (field, type(raw).__name__))
    for value in raw:
        if not isinstance(value, str):
            raise ValueError("%s holds a %s, not a string"
                             % (field, type(value).__name__))
    return set(raw)


def _shape_approvals(data) -> dict:
    """id -> when that grant runs out (0 = never), the shape `_save` writes.

    The bare list older stores kept reads as one forever grant per id, so an
    upgrade does not forget the customers already let in. The map branch is
    strict: `int(value)` used to turn a string or a float into a plausible
    expiry, and a `continue` used to drop an entry it could not read -- both
    changed who is let in without a word.
    """
    raw = data.get("approvals", [])
    if isinstance(raw, list):
        return {str(key).lower(): 0 for key in _shape_names(data, "approvals")}
    if not isinstance(raw, dict):
        raise ValueError("approvals is %s, not an object or a list"
                         % type(raw).__name__)
    approvals = {}
    for key, value in raw.items():
        if not _shape_int(value):
            raise ValueError("approvals[%s] is %s, not an integer"
                             % (key, type(value).__name__))
        approvals[str(key).lower()] = value
    return approvals


# The two logs, field by field as `note_request` and `note_honeypot` write
# them; `int` means a JSON integer (`_shape_int`), not `true`.
_REQUEST_FIELDS = (("first", int), ("last", int), ("count", int),
                   ("fp", str), ("tag", str))
_HONEYPOT_FIELDS = (("first", int), ("last", int), ("count", int),
                    ("hwid", str), ("fp", str))


def _shape_log(data, field, fields) -> dict:
    """`field` is {str: {every one of `fields`, with those types, no others}}.

    The request queue and the honeypot log are what an operator reads to decide
    who gets in, so a hand-edited row is treated like any other broken field:
    said out loud, not skipped.
    """
    raw = data.get(field, {})
    if not isinstance(raw, dict):
        raise ValueError("%s is %s, not an object"
                         % (field, type(raw).__name__))
    wanted = sorted(name for name, _ in fields)
    entries = {}
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            raise ValueError("%s[%s] is %s, not an object"
                             % (field, key, type(entry).__name__))
        if sorted(entry) != wanted:
            raise ValueError("%s[%s] has the fields %s, not %s"
                             % (field, key, sorted(entry), wanted))
        for name, kind in fields:
            value = entry[name]
            if kind is int and not _shape_int(value):
                raise ValueError("%s[%s][%s] is %s, not an integer"
                                 % (field, key, name, type(value).__name__))
            if kind is str and not isinstance(value, str):
                raise ValueError("%s[%s][%s] is %s, not a string"
                                 % (field, key, name, type(value).__name__))
        entries[key] = dict(entry)
    return entries


def _file_digest(path: str) -> bytes:
    """sha256 of a file's bytes, streamed: a broken store can be large."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(262144), b""):
            digest.update(chunk)
    return digest.digest()


# Connections the public server will hold at once before it starts
# answering `503` instead of spawning a thread (ACTIVATION_MAX_CONNECTIONS).
DEFAULT_MAX_CONNECTIONS = 128



class Store:
    """Machine quota + replay window.

    Both live behind one lock in memory and are mirrored to a JSON file. That is
    enough for one process; a deployment with several replicas wants a shared
    store (Redis, a table) with the same two operations, not a different
    contract: `seen(nonce)` must answer "this nonce was accepted before", and
    `machines(hwid)` must answer "how many leases has this machine ever had"
    -- the quota counts distinct machines over the store's lifetime, and only
    an admin `deny` takes one back.

    Three files, because the two things it stores have different durability
    needs. The replay window has to be durable *before* the reply goes out --
    a nonce answered but forgotten is a captured request line that can be
    replayed once -- while the rest (counters, the request log, honeypots) is
    operator bookkeeping that can trail memory by a fraction of a second:

    * `<path>` -- the snapshot: nonces, machines, approvals, denied, revoked,
      requests, honeypots, as one JSON object. Written by `_save` when the
      batch is due (see `_mark_dirty`), immediately for an admin decision,
      and on `close`.
    * `<path>.nonces` -- append-only log, one JSON line per accepted nonce,
      fsynced inside `accept`. Replayed over the snapshot on load and
      truncated once a snapshot holds its records.
    * `<path>.bak` -- the previous snapshot, one generation, kept by `_save`.

    Two rules keep those files from costing you a release:

    * A missing file starts empty (first run); a file that exists but cannot be
      read is fatal (`StoreCorrupt`) -- never a silent empty start, which would
      forget denied/revoked builds. The broken file is copied to
      `<path>.corrupt-<unix time>` first, byte for byte, and left in place --
      once per distinct content: a later start that finds a copy of exactly
      those bytes reuses it instead of writing another (`_corrupt`).
    * Every save keeps exactly one previous generation in `<path>.bak` (see
      `_save`), so "restore it from the backup" is a real answer.

    The log has one rule of its own: only its *last* line can be torn (a crash
    in the middle of an append), so a torn tail is dropped and the file is
    truncated back to the last whole record; anything unreadable earlier is
    corruption like any other and stops the start with a copy kept.
    """

    # How much bookkeeping may be in memory only: whichever comes first.
    # Small enough that a kill loses a fraction of a second of request-log
    # entries, large enough that a burst of activations shares one rewrite.
    FLUSH_SECONDS = 0.25
    FLUSH_EVENTS = 256

    def __init__(self, path: str | None, window: int, flush: str = "batch"):
        # flush="every-event" is the pre-log behaviour (a full snapshot after
        # each change). Nothing in the server uses it; the bench does, to
        # price the split against what it replaced, and the durability tests
        # use it where they want a generation boundary per mutation.
        if flush not in ("batch", "every-event"):
            raise ValueError("flush wants 'batch' or 'every-event'")
        self.flush = flush
        self.path = path
        self.window = window
        self.lock = threading.Lock()
        self.log_path = path + ".nonces" if path else None
        self._dirty = 0
        self._saves = 0
        self._last_flush = time.monotonic()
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

    def _quarantined_copy(self, path: str | None = None) -> str | None:
        """An existing `<path>.corrupt-*` holding exactly the broken bytes.

        `None` when there is no such copy -- including when a stored copy
        cannot be read (gone, a directory, permissions), which is not a match:
        the caller copies the file as it always did, and the copy-failure path
        below still reports a real failure.
        """
        broken_path = path or self.path
        folder = os.path.dirname(broken_path) or "."
        prefix = os.path.basename(broken_path) + ".corrupt-"
        try:
            names = sorted(os.listdir(folder))
            broken = _file_digest(broken_path)
        except OSError:
            return None
        for name in names:
            if not name.startswith(prefix):
                continue
            candidate = os.path.join(folder, name)
            try:
                if _file_digest(candidate) == broken:
                    return candidate
            except OSError:
                continue
        return None

    def _corrupt(self, reason: str, path: str | None = None) -> StoreCorrupt:
        """Keep a byte-for-byte copy of the broken file and describe it.

        The copy is what an operator can inspect (or hand to a bug report)
        without the next start touching it again; the original stays exactly
        where it is so the documented fix -- restore from `.bak`, or delete it
        on purpose -- works on the real file.

        One copy per distinct content, not one per start: a systemd restart
        loop on the same broken file would otherwise leave an identical
        `<path>.corrupt-<time>` behind every few seconds, without bound. If a
        copy of exactly these bytes is already there, it is reused and nothing
        is written; different bytes are a different corruption and still get
        their own copy.
        """
        broken_path = path or self.path
        same = self._quarantined_copy(broken_path)
        if same is not None:
            return StoreCorrupt(broken_path, same, reason, self._log_hint(broken_path))
        stamp = int(time.time())
        copy_path = "%s.corrupt-%d" % (broken_path, stamp)
        serial = 1
        while os.path.exists(copy_path):
            copy_path = "%s.corrupt-%d.%d" % (broken_path, stamp, serial)
            serial += 1
        try:
            shutil.copyfile(broken_path, copy_path)
        except OSError as failed:
            return StoreCorrupt(broken_path, None,
                                "%s; keeping a copy failed too: %s"
                                % (reason, failed.strerror or failed),
                                self._log_hint(broken_path))
        return StoreCorrupt(broken_path, copy_path, reason, self._log_hint(broken_path))

    def _log_hint(self, broken_path: str) -> str | None:
        """The way out when it is the replay log, not the snapshot, that broke.

        Deleting the log is the only repair it has (there is no `.bak` of an
        append-only file), and it costs exactly what the file held: the
        nonces accepted since the last snapshot -- a bounded replay window the
        operator is choosing to give up.
        """
        if broken_path != self.log_path:
            return None
        return ("activate: the snapshot is untouched; delete %s to drop the "
                "nonces accepted since the last snapshot -- those request "
                "lines could then be replayed once -- or copy it away first."
                % broken_path)

    def _load(self):
        """Read the snapshot, then replay the log over it -- in that order."""
        if self.path and os.path.exists(self.path):
            self._load_snapshot()
        self._load_nonce_log()

    def _load_snapshot(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except ValueError as bad:
            # json.JSONDecodeError is a ValueError; a half-written or truncated
            # file lands here.
            raise self._corrupt("not valid JSON: %s" % bad) from bad
        except OSError as bad:
            raise self._corrupt("cannot read it: %s"
                                % (bad.strerror or bad)) from bad
        if not isinstance(data, dict):
            raise self._corrupt("the root is %s, not a JSON object"
                                % type(data).__name__)
        try:
            # Every field is read through the shape helpers above, so a value
            # of the wrong kind lands in the `except` below with the field
            # named -- never as a coerced stand-in. Approvals still accept the
            # bare list older stores wrote; see `_shape_approvals`.
            self.nonces = _shape_counts(data, "nonces")
            self.machines = _shape_counts(data, "machines")
            self.approvals = _shape_approvals(data)
            self.denied = _shape_names(data, "denied")
            self.revoked = _shape_names(data, "revoked")
            self.requests = _shape_log(data, "requests", _REQUEST_FIELDS)
            self.honeypot_hits = _shape_log(data, "honeypots", _HONEYPOT_FIELDS)
        except (AttributeError, TypeError, ValueError) as bad:
            # Right shape at the root, unusable values below it (a list where a
            # map belongs, and so on). Same rule as above: say it, do not guess.
            raise self._corrupt("unexpected structure: %s" % bad) from bad

    def _load_nonce_log(self):
        """Replay the nonces accepted since the last snapshot.

        Only the last line can be torn (a crash in the middle of the append),
        so an unreadable *last* line is dropped and the file is truncated back
        to the last whole record; an unreadable line anywhere else is
        corruption, with the same copy-and-refuse rule as the snapshot.
        Replaying is idempotent: a record the snapshot already holds writes the
        same nonce/time pair again, which is why the truncation can lag the
        snapshot by a crash without consequence.
        """
        if not self.log_path or not os.path.exists(self.log_path):
            return
        try:
            with open(self.log_path, "rb") as handle:
                raw = handle.read()
        except OSError as bad:
            raise self._corrupt("cannot read it: %s"
                                % (bad.strerror or bad), self.log_path) from bad
        now = int(time.time())
        lines = raw.split(b"\n")
        if lines[-1] == b"":                 # the file ends with a newline
            lines.pop()
        good = 0                             # bytes covered by whole records
        for index, line in enumerate(lines):
            last = index == len(lines) - 1
            try:
                record = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as bad:
                if last:
                    break                    # torn tail: the append never finished
                raise self._corrupt("line %d is not JSON (%s)" % (index + 1, bad),
                                    self.log_path) from bad
            try:
                key, stamp = record["k"], record["v"]
                if (not isinstance(key, str) or len(key) != 16
                        or key.strip("0123456789abcdef")
                        or isinstance(stamp, bool) or not isinstance(stamp, int)):
                    raise TypeError("wants {k: 16 hex, v: unix time}")
            except (KeyError, TypeError) as bad:
                raise self._corrupt("line %d is not a nonce record: %s"
                                    % (index + 1, bad), self.log_path) from bad
            good += len(line) + 1
            if stamp > now - self.window:    # expired records need no replay
                self.nonces[key] = max(stamp, self.nonces.get(key, stamp))
        if good > len(raw):
            # The record parsed but its newline did not land: end the line so
            # the next append starts on a whole one (truncating "up" to `good`
            # would extend the file with NULs and break the next load).
            self._close_last_line()
        elif good != len(raw):
            self._truncate_log(good)

    def _close_last_line(self) -> None:
        """Terminate a record whose trailing newline was lost, durably."""
        try:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as bad:
            raise StoreCorrupt(self.log_path, None,
                               "cannot finish the last record: %s"
                               % (bad.strerror or bad),
                               "activate: the snapshot is untouched; copy %s "
                               "away and delete it to start again." % self.log_path) from bad

    def _truncate_log(self, size: int) -> None:
        """Cut the log back to `size` bytes and make that durable.

        Fatal when it fails: the next append would land behind a torn record
        and turn a recoverable tail into a log no start can read.
        """
        if not self.log_path or not os.path.exists(self.log_path):
            return
        try:
            with open(self.log_path, "r+b") as handle:
                handle.truncate(size)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as bad:
            raise StoreCorrupt(self.log_path, None,
                               "cannot truncate the torn tail: %s"
                               % (bad.strerror or bad),
                               "activate: the snapshot is untouched; copy %s "
                               "away and delete it to start again." % self.log_path) from bad

    def _append_nonce(self, key: str, stamp: int) -> None:
        """Make one accepted nonce durable before its reply goes out.

        The snapshot is batched; this is not, on purpose. A nonce that is
        answered but forgotten is a captured request line that can be replayed
        once -- the one thing this window exists to stop -- so it costs one
        small fsynced append per activation instead of a rewrite of the store.
        """
        if not self.log_path:
            return
        created = not os.path.exists(self.log_path)
        line = json.dumps({"k": key, "v": stamp}) + "\n"
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        if created:
            # The append created the file, so the write is only half durable:
            # the bytes are on disk but the *name* is a directory entry, and a
            # crash before the directory is fsynced can leave a log that is not
            # there -- exactly the lost nonce this write exists to prevent.
            # Only on creation: later appends add no entry, and the file's own
            # fsync above already covers their bytes.
            _fsync_dir(os.path.dirname(os.path.abspath(self.log_path)))

    def _mark_dirty(self) -> None:
        """Memory is ahead of the file: write it when the batch is worth it.

        Called with the lock held, by the handlers' bookkeeping
        (`note_request`, `note_honeypot`) and by `accept`. Admin decisions do
        not come through here -- they call `_save` directly, because an
        operator who just pressed approve should not learn about a lost
        approval from a crash.
        """
        self._dirty += 1
        if (self.flush == "every-event"
                or self._dirty >= self.FLUSH_EVENTS
                or time.monotonic() - self._last_flush >= self.FLUSH_SECONDS):
            self._save()

    def close(self) -> None:
        """Write what the batching still owes: shutdown, tests, a clean stop."""
        with self.lock:
            if self._dirty:
                self._save()

    def _save(self):
        """Write the store so a crash cannot leave a half-written file.

        The bytes are validated (`json.loads` on the payload) before any file
        is touched, then: payload -> `<path>.tmp`, flushed and fsynced; if a
        store already exists, it is copied to `<path>.bak` (tmp + replace +
        fsync, so the backup is never a half-written file either);
        `<path>.tmp` is renamed over `<path>`; the directory is fsynced.

        One generation of backup on purpose: `.bak` always holds exactly the
        state the previous save wrote, which is what "restore the backup after
        a corrupt write" needs. Rotating more would only add stale copies
        nobody can tell apart.
        """
        if not self.path:
            # Memory-only store (`ACTIVATION_STORE` unset): nothing to write,
            # but clear the batch so `_mark_dirty` stops asking every event.
            self._dirty = 0
            self._last_flush = time.monotonic()
            return
        payload = json.dumps({
            "nonces": self.nonces,
            "machines": self.machines,
            "approvals": {k: self.approvals[k] for k in sorted(self.approvals)},
            "denied": sorted(self.denied),
            "revoked": sorted(self.revoked),
            "requests": self.requests,
            "honeypots": self.honeypot_hits,
        })
        # What is about to become the file, parsed back: a store that cannot be
        # read is what this class refuses to start on, so it must never write
        # one. (json.dumps of plain dicts/lists/ints is always readable; this
        # is the guard that keeps it that way if the payload ever grows.)
        json.loads(payload)
        folder = os.path.dirname(os.path.abspath(self.path))
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if os.path.exists(self.path):
            bak = self.path + ".bak"
            bak_tmp = bak + ".tmp"
            with open(self.path, "rb") as source, open(bak_tmp, "wb") as target:
                shutil.copyfileobj(source, target)
                target.flush()
                os.fsync(target.fileno())
            os.replace(bak_tmp, bak)
            _fsync_dir(folder)
        os.replace(tmp, self.path)
        _fsync_dir(folder)
        # The snapshot now holds every nonce the log has: the log can start
        # over. A crash between the rename above and this truncation only
        # means the same records are replayed over a snapshot that already
        # has them (idempotent by construction, see `_load_nonce_log`).
        self._truncate_log(0)
        self._dirty = 0
        self._saves += 1
        self._last_flush = time.monotonic()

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
            self._mark_dirty()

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
            self._mark_dirty()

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
        if math.isnan(days) or days <= 0 or days > MAX_SUBSCRIPTION_DAYS:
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
            new_machine = machine not in self.machines
            if limit and new_machine and len(self.machines) >= limit:
                return E_QUOTA
            self.nonces[key] = now
            self.machines[machine] = live + 1
            self._append_nonce(key, now)     # durable before the reply
            if new_machine:
                # The quota counts distinct machines over the store's lifetime,
                # so a machine the snapshot forgets can register again for free:
                # a crash between this accept and the next batch would let the
                # count go past ACTIVATION_MAX_MACHINES, and a supervisor that
                # restarts on every crash turns that into a way to mint slots.
                # One write per NEW machine -- not per activation -- so the
                # batch's whole point (no full rewrite per request) stands.
                self._save()
            else:
                self._mark_dirty()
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

# ------------------------------------------------------------------ LPACT2 --
# Secure online activation. The wire, the key schedule and the lease layout are
# the ones the module checks (native/ox.c, "LPACT2"): every field is fixed
# length, every label ends in "|", and the module refuses anything else. The
# primitives are here in the standard library: X25519 (RFC 7748) as a Montgomery
# ladder, HKDF (RFC 5869) over hmac/sha256. Both are pinned by vectors in
# server/test_activate_server.py, and the module pins the same vectors in C.

LP2_LEASE_BODY = 161          # "LA2" | ver | flags | expires | fp | hwid | digest | nonce | aid | cpub | spub
LP2_SIGNED_LEASE = 225        # body + Ed25519ph signature
LP2_CK_LABEL = b"lua-protect/lpact2/ck/v1|"
LP2_WRAP_LABEL = b"lua-protect/lpact2/wrap/v1|"
LP2_TAG_LABEL = b"LP2-WRAP-TAG-v1|"
LP2_STREAM_LABEL = b"LP2-WRAP-STREAM-v1|"
LP2_PKG_LABEL = b"lua-protect/lpact2/pkg/v1|"
LP2_PAY_LABEL = b"lua-protect/lpact2/pay/v1|"
LP2_PKG_STREAM_LABEL = b"LP2-PKG-STREAM-v1|"
LP2_PKG_TAG_LABEL = b"LP2-PKG-TAG-v1|"
LP2_PAY_REQ_LABEL = b"LP2-PAY-REQ-v1|"
X25519_BASE = (9).to_bytes(32, "little")
_P25519 = 2 ** 255 - 19
_A24 = 121665

E_SECURE_OFF = "secure-disabled"


def x25519(scalar: bytes, u: bytes) -> bytes:
    """RFC 7748 X25519: clamped scalar times the u-coordinate `u`."""
    if len(scalar) != 32 or len(u) != 32:
        raise ValueError("x25519 wants 32-byte scalar and u-coordinate")
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(bytes(k), "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    p = _P25519
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p
        z2 = e * (aa + _A24 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def x25519_checked(scalar: bytes, peer: bytes) -> bytes | None:
    """X25519 with the module's two refusals: zero peer key, zero secret."""
    if not any(peer) or not any(scalar):
        return None
    shared = x25519(scalar, peer)
    return shared if any(shared) else None


def x25519_public(scalar: bytes) -> bytes:
    return x25519(scalar, X25519_BASE)


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def lp2_lease_body(expires: int, fp: bytes, hwid: bytes, digest: bytes,
                   nonce: bytes, activation_id: bytes,
                   client_pub: bytes, server_pub: bytes) -> bytes:
    """The 161-byte signed body of a lease v2 (layout: native/ox.c)."""
    sizes = ((fp, 8), (hwid, 16), (digest, 32), (nonce, 16),
             (activation_id, 16), (client_pub, 32), (server_pub, 32))
    for value, size in sizes:
        if len(value) != size:
            raise ValueError("lease v2 field has the wrong length")
    if not 0 <= expires < 2 ** 32:
        raise ValueError("lease v2 expiry out of range")
    body = (b"LA2" + bytes([2, 0]) + struct.pack("<I", expires) + fp + hwid
            + digest + nonce + activation_id + client_pub + server_pub)
    assert len(body) == LP2_LEASE_BODY
    return body


def lp2_ck(master: bytes, activation_id: bytes, fp: bytes, digest: bytes,
           hwid: bytes, expires: int) -> bytes:
    """CK = HKDF(salt=activation_id, IKM=master, info=label|fp|digest|hwid|expiry)."""
    info = (LP2_CK_LABEL + fp + b"|" + digest + b"|" + hwid + b"|"
            + struct.pack(">I", expires))
    return hkdf_sha256(activation_id, master, info, 32)


def lp2_wrap_info(fp: bytes, digest: bytes, client_pub: bytes, server_pub: bytes) -> bytes:
    return (LP2_WRAP_LABEL + fp + b"|" + digest + b"|" + client_pub + b"|"
            + server_pub)


def lp2_wrap(ck: bytes, shared: bytes, activation_id: bytes, fp: bytes,
             digest: bytes, client_pub: bytes, server_pub: bytes,
             body: bytes, wrap_nonce: bytes) -> tuple[bytes, bytes]:
    """Wrap CK under the ECDH secret. Returns (wrapped_ck, wrap_tag)."""
    seed = hkdf_sha256(activation_id, shared,
                       lp2_wrap_info(fp, digest, client_pub, server_pub), 64)
    enc_key, mac_key = seed[:32], seed[32:]
    stream = hmac.new(enc_key, LP2_STREAM_LABEL + wrap_nonce + struct.pack(">I", 0),
                      hashlib.sha256).digest()
    wrapped = bytes(a ^ b for a, b in zip(ck, stream))
    tag = hmac.new(mac_key, LP2_TAG_LABEL + body + wrap_nonce + wrapped,
                   hashlib.sha256).digest()
    return wrapped, tag


def lp2_pkg_seed(ck: bytes, activation_id: bytes, fp: bytes, digest: bytes,
                 length: int = 64) -> bytes:
    """Everything the package needs, derived from one CK.

    salt = activation_id, IKM = CK, info = label|fp|digest. The salt is what
    ties the keys to one issuance: a package fetched with another activation's
    CK does not open.
    """
    return hkdf_sha256(activation_id, ck,
                       LP2_PKG_LABEL + fp + b"|" + digest, length)


def lp2_pkg_encrypt(package: bytes, ck: bytes, activation_id: bytes, fp: bytes,
                    digest: bytes, nonce: bytes | None = None):
    """Encrypt the package under CK. Returns (nonce, tag, ciphertext).

    Encrypt-then-MAC: the tag is over the ciphertext, so a client verifies it
    before decrypting a byte. The stream is one HMAC block per 32 bytes, the
    same shape the module implements in C.
    """
    if nonce is None:
        nonce = os.urandom(16)
    seed = lp2_pkg_seed(ck, activation_id, fp, digest)
    enc_key, mac_key = seed[:32], seed[32:]
    blocks = []
    for index in range((len(package) + 31) // 32):
        blocks.append(hmac.new(enc_key, LP2_PKG_STREAM_LABEL + nonce
                               + struct.pack(">I", index),
                               hashlib.sha256).digest())
    stream = b"".join(blocks)
    ciphertext = bytes(a ^ b for a, b in zip(package, stream))
    tag = hmac.new(mac_key, LP2_PKG_TAG_LABEL + nonce + ciphertext,
                   hashlib.sha256).digest()
    return nonce, tag, ciphertext


def lp2_pay_tag(ck: bytes, activation_id: bytes, fp: bytes, digest: bytes,
                nonce: bytes, now: int) -> bytes:
    """The client's proof that it holds CK for this activation.

    pkey = HKDF(salt=activation_id, IKM=CK, info=pay label|fp|digest)
    tag  = HMAC(pkey, "LP2-PAY-REQ-v1|" || activation_id || fp || digest
                     || nonce || be32(now))
    """
    pkey = hkdf_sha256(activation_id, ck,
                       LP2_PAY_LABEL + fp + b"|" + digest, 32)
    return hmac.new(pkey, LP2_PAY_REQ_LABEL + activation_id + fp + digest
                    + nonce + struct.pack(">I", now), hashlib.sha256).digest()


def parse_pay_request(line: bytes):
    """LPACT2-PAY aid=<32 hex> nonce=<32 hex> tag=<64 hex> now=<unix>.

    Strict, like the activation request: exactly these four fields, each once.
    Raises ValueError(E_MALFORMED).
    """
    try:
        text = line.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValueError(E_MALFORMED)
    parts = text.split()
    if len(parts) != 5 or parts[0] != "LPACT2-PAY":
        raise ValueError(E_MALFORMED)
    fields = {}
    for item in parts[1:]:
        key, sep, value = item.partition("=")
        if not sep or key in fields:
            raise ValueError(E_MALFORMED)
        fields[key] = value
    if set(fields) != {"aid", "nonce", "tag", "now"}:
        raise ValueError(E_MALFORMED)

    def raw(name, size):
        value = fields[name]
        if len(value) != size * 2:
            raise ValueError(E_MALFORMED)
        try:
            return bytes.fromhex(value)
        except ValueError:
            raise ValueError(E_MALFORMED)

    try:
        now = int(fields["now"])
    except ValueError:
        raise ValueError(E_MALFORMED)
    return {"activation_id": raw("aid", 16), "nonce": raw("nonce", 16),
            "tag": raw("tag", 32), "now": now}


def parse_request2(line: bytes):
    """LPACT2 hwid=<32 hex> fp=<16 hex> nonce=<32 hex> tag=<16 hex> epk=<64 hex> now=<unix>.

    Strict: exactly these six fields, each once, each at its length.
    Raises ValueError(E_MALFORMED).
    """
    try:
        text = line.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValueError(E_MALFORMED)
    parts = text.split()
    if len(parts) != 7 or parts[0] != "LPACT2":
        raise ValueError(E_MALFORMED)
    fields = {}
    for item in parts[1:]:
        key, sep, value = item.partition("=")
        if not sep or key in fields:
            raise ValueError(E_MALFORMED)
        fields[key] = value
    if set(fields) != {"hwid", "fp", "nonce", "tag", "epk", "now"}:
        raise ValueError(E_MALFORMED)

    def raw(name, size):
        value = fields[name]
        if len(value) != size * 2:
            raise ValueError(E_MALFORMED)
        try:
            return bytes.fromhex(value)
        except ValueError:
            raise ValueError(E_MALFORMED)

    try:
        now = int(fields["now"])
    except ValueError:
        raise ValueError(E_MALFORMED)
    return {
        "hwid": raw("hwid", 16),
        "fingerprint": raw("fp", 8),
        "nonce": raw("nonce", 16),
        "tag": raw("tag", 8),
        "client_pub": raw("epk", 32),
        "now": now,
    }


def lp2_reply_line(lease: bytes, wrap_nonce: bytes, wrapped: bytes, tag: bytes) -> bytes:
    return (b"LPACT2 lease=" + lease.hex().encode("ascii")
            + b" wnonce=" + wrap_nonce.hex().encode("ascii")
            + b" wck=" + wrapped.hex().encode("ascii")
            + b" wtag=" + tag.hex().encode("ascii"))


def issue_lpact2(master: bytes, signer: bytes, digest: bytes, request: dict,
                 expires: int, nonce_src=None):
    """One LPACT2 issuance: returns (reply line, activation_id), or raises ValueError.

    The server's ephemeral private key is generated here, used once, and
    dropped on return. `nonce_src` (bytes, 48) is injectable for the vectors:
    activation_id (16), server ephemeral private key (32); the wrap nonce is
    drawn from the OS in production. Tests pass all of it explicitly.
    """
    fp, hwid = request["fingerprint"], request["hwid"]
    client_pub = request["client_pub"]
    if nonce_src is None:
        activation_id = os.urandom(16)
        server_priv = os.urandom(32)
        wrap_nonce = os.urandom(16)
    else:
        activation_id, server_priv, wrap_nonce = nonce_src
    server_pub = x25519_public(server_priv)
    shared = x25519_checked(server_priv, client_pub)
    if shared is None:
        raise ValueError(E_MALFORMED)
    body = lp2_lease_body(expires, fp, hwid, digest, request["nonce"],
                          activation_id, client_pub, server_pub)
    ck = lp2_ck(master, activation_id, fp, digest, hwid, expires)
    wrapped, tag = lp2_wrap(ck, shared, activation_id, fp, digest,
                            client_pub, server_pub, body, wrap_nonce)
    lease = sign_lease(signer, body)
    assert len(lease) == LP2_SIGNED_LEASE
    # Forget the ephemeral private key and every secret derived from it.
    server_priv = bytes(32)
    shared = bytes(32)
    ck = bytes(32)
    return lp2_reply_line(lease, wrap_nonce, wrapped, tag), activation_id


def _load_master_key():
    """LP_MASTER_KEY_HEX (64+ hex) or LP_MASTER_KEY_FILE (0600, >= 32 bytes)."""
    hex_key = os.environ.get("LP_MASTER_KEY_HEX")
    key_file = os.environ.get("LP_MASTER_KEY_FILE")
    if hex_key and key_file:
        raise SystemExit("activate: set LP_MASTER_KEY_HEX or LP_MASTER_KEY_FILE, not both")
    if hex_key is not None:
        text = hex_key.strip()
        try:
            key = bytes.fromhex(text)
        except ValueError:
            raise SystemExit("activate: LP_MASTER_KEY_HEX is not hex")
    elif key_file:
        try:
            mode = os.stat(key_file).st_mode & 0o777
            with open(key_file, "rb") as handle:
                raw = handle.read()
        except OSError as bad:
            raise SystemExit("activate: cannot read LP_MASTER_KEY_FILE %s: %s"
                             % (key_file, bad.strerror or bad))
        if mode & 0o077:
            raise SystemExit("activate: LP_MASTER_KEY_FILE %s must be mode 0600 "
                             "(it is %o)" % (key_file, mode))
        text = raw.strip()
        try:
            key = bytes.fromhex(text.decode("ascii")) if len(text) == 64 else raw
        except (ValueError, UnicodeDecodeError):
            key = raw
    else:
        return None
    if len(key) < 32:
        raise SystemExit("activate: the master key must be at least 32 bytes")
    return key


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
        # How many connections may be live at once (beyond that they are shed
        # with a 503). A thread per connection means this is also the thread
        # ceiling; 128 leaves room for a burst of artifacts retrying at once.
        self.max_connections = int(os.environ.get(
            "ACTIVATION_MAX_CONNECTIONS", str(DEFAULT_MAX_CONNECTIONS)))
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
        # Approve is the default. "open" must be typed: a deployment that
        # forgets the variable gets the queue, not a server that leases every
        # machine that asks. Any value that is not "open" is read as approve.
        approve_mode = os.environ.get("ACTIVATION_APPROVE", "approve").strip().lower()
        self.approve = approve_mode != "open"
        self.open_mode = not self.approve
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
            # Raw 32 bytes are taken as they are: stripping them would eat a
            # seed whose first or last byte happens to be whitespace. Only the
            # hex form (64 digits, with a trailing newline allowed) is decoded.
            if len(seed) != 32:
                text = seed.strip()
                if len(text) == 64:
                    try:
                        seed = bytes.fromhex(text.decode("ascii"))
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

        # Secure mode (LPACT2). Off by default; when on, it refuses to start
        # without the master key (CK is derived from it) and without the
        # issuer key (a secure lease is always signed). No fallback: a secure
        # deployment never answers LPACT1 from a secure build's client.
        self.secure = os.environ.get("ACTIVATION_SECURE", "").strip().lower() in (
            "1", "true", "yes", "on")
        self.master = _load_master_key()
        if self.secure:
            if self.master is None:
                raise SystemExit("activate: secure mode (ACTIVATION_SECURE=1) "
                                 "refuses to start: set LP_MASTER_KEY_HEX or "
                                 "LP_MASTER_KEY_FILE (32+ bytes)")
            if self.signer is None:
                raise SystemExit("activate: secure mode needs ACTIVATION_SIGN_KEY: "
                                 "a secure lease is always signed")
        # Replay state for LPACT2: SHA256(nonce|fp) and every issued
        # activation_id, each kept until its lease ends plus the clock skew.
        # Two replay tables, both pruned by expiry: `lp2_seen` holds the
        # request keys (SHA256(nonce|fp)) and the issued activation_ids, so a
        # replayed activation is refused; `lp2_grants` keeps, per activation,
        # what the package fetch has to know to recompute CK -- never CK
        # itself, which is derived from the master key on demand.
        self.lp2_seen = {}
        self.lp2_grants = {}
        self.lp2_lock = threading.Lock()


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
                time.sleep(1.0)  # nosemgrep: python.lang.best-practice.arbitrary-sleep -- revocation-file poll cadence (1s), not a race workaround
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

    # A client that opens a socket and never finishes its header holds a thread
    # and a slot until something gives up on it; without this, nothing does.
    # Ten seconds is far more than a loopback artifact needs to write one line
    # and far less than a slowloris can afford to spend per connection.
    timeout = 10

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

    def _lp2_prune(self, now: int) -> None:
        cfg = self.config
        for key in [k for k, until in cfg.lp2_seen.items() if until < now]:
            del cfg.lp2_seen[key]
        for key in [k for k, grant in cfg.lp2_grants.items()
                    if grant["until"] < now]:
            del cfg.lp2_grants[key]

    def _handle_lpact2(self, raw: bytes, want_payload: bool) -> None:
        """Secure activation. Every refusal happens before a CK exists.

        Order: secure mode on, request well-formed, clock, deny list, honeypot,
        approval (pending means no CK), blob present for the build, replay,
        quota, then issuance. The blob is read only to take its digest; it is
        never sent on this path (the package goes out on /payload only, and
        only after the lease checks pass).
        """
        cfg = self.config

        def refuse(code: int, reason: str) -> None:
            self._reply(code, "LPACT2 error=" + reason)

        if want_payload:
            refuse(403, E_MALFORMED)      # /payload answers LPACT2-PAY, not LPACT2
            return
        if not cfg.secure:
            refuse(403, E_SECURE_OFF)
            return
        try:
            request = parse_request2(raw)
        except ValueError as bad:
            refuse(403, str(bad))
            return
        now = int(time.time())
        if abs(request["now"] - now) > cfg.max_skew:
            refuse(403, E_CLOCK)
            return
        build = request["fingerprint"].hex()
        if build in cfg.deny or cfg.is_revoked(build):
            refuse(403, E_REVOKED)
            return
        if request["tag"].hex() in cfg.honeypots:
            cfg.store.note_honeypot(request["tag"], request["hwid"],
                                    request["fingerprint"], now)
            refuse(403, E_DENIED)
            return
        cfg.store.note_request(request["hwid"], request["fingerprint"],
                               request["tag"], now)
        verdict = cfg.store.decision(request["hwid"], request["fingerprint"], now)
        if cfg.approve:
            if verdict:
                refuse(403, verdict)
                return
        elif verdict in (E_DENIED, E_REVOKED, E_EXPIRED):
            refuse(403, verdict)
            return
        blob = self._payload_blob(build)
        if blob is None:
            refuse(403, "unavailable")
            return
        digest = hashlib.sha256(blob).digest()
        expires = now + int(cfg.days * 86400)
        subscription_end = cfg.store.subscription_end(request["hwid"])
        if subscription_end and subscription_end < expires:
            expires = subscription_end
        key = hashlib.sha256(request["nonce"] + request["fingerprint"]).digest()
        with cfg.lp2_lock:
            self._lp2_prune(now)
            if key in cfg.lp2_seen:
                refuse(403, E_REPLAY)
                return
            cfg.lp2_seen[key] = expires + cfg.max_skew
        error = cfg.store.accept(request["nonce"], request["hwid"],
                                 cfg.max_machines, now)
        if error:
            refuse(403, error)
            return
        try:
            line, activation_id = issue_lpact2(cfg.master, cfg.signer, digest,
                                               request, expires)
        except ValueError as bad:
            refuse(403, str(bad))
            return
        with cfg.lp2_lock:
            if activation_id in cfg.lp2_seen:
                refuse(403, E_REPLAY)
                return
            cfg.lp2_seen[activation_id] = expires + cfg.max_skew
            # What /payload needs to recompute CK: the signed facts of this
            # activation. Not CK: a copy of it on disk or in memory is what
            # the master key is there to avoid (it is derived again on demand).
            cfg.lp2_grants[activation_id] = {
                "fp": request["fingerprint"],
                "digest": digest,
                "hwid": request["hwid"],
                "expires": expires,
                "until": expires + cfg.max_skew,
            }
        self._reply(200, line.decode("ascii"))

    def _handle_lpact2_payload(self, raw: bytes) -> None:
        """One secure package fetch: /payload for a client that holds CK.

        Nothing here is trusted from the request except the activation_id (a
        signed, single-issuance value) and a tag that proves the caller derived
        CK for it. The digest, fingerprint and expiry come from the server's
        own record, so a client cannot ask for another build's package, and the
        package is re-encrypted for this activation only.

        The reply is `LPACT2PKG nonce=<hex> tag=<hex>` and a newline, then the
        ciphertext. The client checks the tag before decrypting, and the
        plaintext's SHA-256 must equal the digest compiled into the module.
        """
        cfg = self.config

        def refuse(code: int, reason: str) -> None:
            self._reply(code, "LPACT2PKG error=" + reason)

        if not cfg.secure:
            refuse(403, E_SECURE_OFF)
            return
        try:
            request = parse_pay_request(raw)
        except ValueError as bad:
            refuse(403, str(bad))
            return
        now = int(time.time())
        if abs(request["now"] - now) > cfg.max_skew:
            refuse(403, E_CLOCK)
            return
        aid = request["activation_id"]
        with cfg.lp2_lock:
            self._lp2_prune(now)
            grant = cfg.lp2_grants.get(aid)
            if grant is not None:
                grant = dict(grant)
        if grant is None:
            # Never issued, already pruned, or from another server process.
            # Same answer in all three cases: an unknown activation is not a
            # hint about which ones exist.
            refuse(403, E_DENIED)
            return
        if grant["expires"] < now:
            refuse(403, E_EXPIRED)
            return
        build = grant["fp"].hex()
        if build in cfg.deny or cfg.is_revoked(build):
            refuse(403, E_REVOKED)
            return
        ck = lp2_ck(cfg.master, aid, grant["fp"], grant["digest"], grant["hwid"],
                    grant["expires"])
        want = lp2_pay_tag(ck, aid, grant["fp"], grant["digest"],
                           request["nonce"], request["now"])
        if not hmac.compare_digest(want, request["tag"]):
            ck = bytes(32)
            # A wrong tag means the caller does not hold CK for this
            # activation: no package, and no detail about why not.
            refuse(403, E_DENIED)
            return
        blob = self._payload_blob(build)
        if blob is None:
            refuse(403, "unavailable")
            return
        if hashlib.sha256(blob).digest() != grant["digest"]:
            # The file was replaced after this build was issued. Answering
            # `unavailable` keeps a probe from learning which side differs;
            # the operator gets the detail on stderr.
            sys.stderr.write("activate: payload %s was replaced after issuance "
                             "(digest mismatch)\n" % build)
            refuse(403, "unavailable")
            return
        nonce, tag, ciphertext = lp2_pkg_encrypt(blob, ck, aid, grant["fp"],
                                                 grant["digest"])
        # CK is derived again per request and dropped here: nothing keeps it,
        # so a dump of this process cannot open a package the client still has.
        ck = bytes(32)
        self._reply_bytes(200, b"LPACT2PKG nonce=" + nonce.hex().encode("ascii")
                          + b" tag=" + tag.hex().encode("ascii")
                          + b"\n" + ciphertext)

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
            raw = self.rfile.read(length)
        except OSError:
            self._reply(400, PREFIX.decode() + " error=" + E_MALFORMED)
            return
        if raw.startswith(b"LPACT2-PAY "):
            self._handle_lpact2_payload(raw)
            return
        if raw.startswith(b"LPACT2 "):
            self._handle_lpact2(raw, want_payload)
            return
        try:
            request = parse_request(raw)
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


# ---------------------------------------------------------------- pdb files --
# A PDB (docs/pdb.md) is the build's symbol map, kept on the server and never
# in the artifact. One file per build, named by the build mark the artifact
# already carries: exactly 12 lowercase hex digits, which is also what makes
# "../" and a 16-hex activation fingerprint unrepresentable -- the name is
# validated, never sanitised.
PDB_FP_LEN = 12
PDB_HEX = "0123456789abcdef"
PDB_MAX_BYTES = 16 * 1024 * 1024


def pdb_fp_ok(value: str) -> bool:
    """True for the only thing that may become a file name here."""
    return len(value) == PDB_FP_LEN and not value.strip(PDB_HEX)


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

    def _reply_bytes(self, code: int, blob: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(blob)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(blob)

    def _pdb_dir(self):
        """The `pdb/` directory beside the store file, or None.

        A PDB is durable state, so it lives next to the store (`server-data/`
        in a normal install) and goes away with `--purge-data`, which removes
        that directory whole. Without ACTIVATION_STORE the server keeps no
        data directory at all and there is nowhere to put one.
        """
        path = getattr(self.config.store, "path", None)
        if not path:
            return None
        return os.path.join(os.path.dirname(os.path.abspath(path)), "pdb")

    def _pdb_write(self, folder: str, fp: str, blob: bytes):
        """Store `blob` at `<folder>/<fp>.json` atomically, mode 0600.

        Same shape as `Store._save`: a temp file in the same directory,
        flushed and fsynced, renamed over the target, then the directory
        fsynced -- so a reader sees the old file or the new one, never half of
        either. The temp file is created 0600, and a rename keeps that mode, so
        an older wider file is replaced by a 0600 one.
        """
        os.makedirs(folder, mode=0o700, exist_ok=True)
        target = os.path.join(folder, fp + ".json")
        created = not os.path.exists(target)
        tmp = target + ".tmp"
        handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(blob)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, target)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _fsync_dir(folder)
        return target, created

    def _raw_body(self, limit: int):
        """(blob, None) or (None, (code, error)) -- the body, unparsed.

        `_body()` parses JSON with a 64 KiB cap, which is right for the admin
        verbs and wrong for a PDB: this one is checked for size first and read
        as bytes, so a large upload is refused before it is read.
        """
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, (400, "Content-Length wants a number")
        if length <= 0:
            return None, (400, "empty body: a pdb is a JSON object")
        if length > limit:
            return None, (413, "pdb is larger than %d bytes" % limit)
        blob = self.rfile.read(length)
        if len(blob) != length:
            return None, (400, "short body: %d of %d bytes" % (len(blob), length))
        return blob, None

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

    def _post_pdb(self, fp: str) -> None:
        """Store one build's PDB, after checking the name and the body."""
        if not pdb_fp_ok(fp):
            self._json(400, {"error": "fp wants 12 lowercase hex digits"})
            return
        folder = self._pdb_dir()
        if folder is None:
            self._json(409, {"error": "no data directory (ACTIVATION_STORE "
                                      "is unset): nowhere to keep a pdb"})
            return
        blob, refusal = self._raw_body(PDB_MAX_BYTES)
        if refusal is not None:
            code, reason = refusal
            self._json(code, {"error": reason})
            return
        try:
            doc = json.loads(blob)
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "body is not JSON"})
            return
        if not isinstance(doc, dict):
            self._json(400, {"error": "body is not a JSON object"})
            return
        version = doc.get("version")
        if isinstance(version, bool) or version != 1:
            self._json(400, {"error": "version wants 1"})
            return
        if doc.get("fp") != fp:
            self._json(400, {"error": "the body's fp does not match the path"})
            return
        try:
            target, created = self._pdb_write(folder, fp, blob)
        except OSError as bad:
            self._json(500, {"error": "cannot store the pdb: %s"
                                      % (bad.strerror or bad)})
            return
        print("activate: stored pdb %s (%d bytes, %s)" % (
            fp, len(blob), "new" if created else "replaced"), file=sys.stderr)
        self._json(200, {"fp": fp, "bytes": len(blob), "created": created,
                         "stored": os.path.basename(target)})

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
            # Connections answered 503 because the cap was full (see
            # `BoundedThreadingHTTPServer`): a non-zero number here on a quiet
            # server is either a burst or somebody probing the front door.
            snap["shed_connections"] = getattr(self.server, "shed", 0)
            snap["max_connections"] = self.config.max_connections
            self._json(200, snap)
            return
        if path == "/admin/requests":
            self._json(200, {"requests": store.snapshot()["requests"]})
            return
        if path.startswith("/admin/pdb/"):
            # The PDB the build's symbols live in (docs/pdb.md). Reads only:
            # there is deliberately no listing endpoint -- a directory listing
            # of every build's symbols is not something this API hands out.
            fp = path[len("/admin/pdb/"):]
            if not pdb_fp_ok(fp):
                self._json(400, {"error": "fp wants 12 lowercase hex digits"})
                return
            folder = self._pdb_dir()
            if folder is None:
                self._json(409, {"error": "no data directory (ACTIVATION_STORE "
                                          "is unset): nowhere to keep a pdb"})
                return
            try:
                with open(os.path.join(folder, fp + ".json"), "rb") as handle:
                    blob = handle.read()
            except FileNotFoundError:
                self._json(404, {"error": "no pdb for that build"})
                return
            except OSError as bad:
                self._json(500, {"error": "cannot read the pdb: %s"
                                          % (bad.strerror or bad)})
                return
            self._reply_bytes(200, blob)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):                       # noqa: N802 - http.server API
        if not self._guard():
            return
        store = self.config.store
        path = self.path.split("?")[0]
        if path.startswith("/admin/pdb/"):
            # An upload, before `_body()`: that one parses JSON with a 64 KiB
            # cap, and this body is checked for size and read as bytes.
            self._post_pdb(path[len("/admin/pdb/"):])
            return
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


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a hard cap on live connections.

    Every connection costs a thread, and a thread that is waiting for a header
    it will never get costs one for `Handler.timeout` seconds. Unbounded, that
    is a free way to exhaust the process from one address: the rate limiter
    counts requests, and a connection that has not sent one is not a request.

    Past the cap the server sheds: the connection is answered with a 503 and
    closed immediately, which costs no thread. Shedding is deliberately dumb --
    the client that gets it was not going to be served in finite time anyway --
    and it is counted in `shed` so the admin status can show it (the counter is
    bumped without a lock, so under a stampede it may trail by a few).
    """

    MAX_CONNECTIONS = DEFAULT_MAX_CONNECTIONS
    SHED_REPLY = (b"HTTP/1.1 503 Service Unavailable\r\n"
                  b"Content-Length: 0\r\nConnection: close\r\n\r\n")

    def __init__(self, *args, max_connections=None, **kwargs):
        super().__init__(*args, **kwargs)
        cap = int(max_connections or self.MAX_CONNECTIONS)
        self.max_connections = max(1, cap)
        self._slots = threading.BoundedSemaphore(self.max_connections)
        self.shed = 0

    def process_request(self, request, client_address):
        # Non-blocking acquire: a blocked server would just move the queue.
        if not self._slots.acquire(blocking=False):
            self.shed += 1
            try:
                request.sendall(self.SHED_REPLY)
            except OSError:
                pass                      # the peer may be gone already
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class LoopbackServer(BoundedThreadingHTTPServer):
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
    try:
        config = Config()
    except StoreCorrupt as broken:
        # A store that cannot be read is not a reason to start empty: that is
        # how a revoked build becomes valid again. Say what happened, where the
        # copy is, and how to get back -- then exit 1.
        print(_store_fatal(broken), file=sys.stderr)
        raise SystemExit(1) from broken
    Handler.config = config
    try:
        server = BoundedThreadingHTTPServer(
            (config.host, config.port), Handler,
            max_connections=config.max_connections)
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
    if config.open_mode:
        print("activate: WARNING: ACTIVATION_APPROVE=open -- every machine with a "
              "good HMAC gets a lease without your approval (quota and deny list "
              "still apply). Use approve unless that is what you mean.",
              file=sys.stderr)
    print("activate: secure mode (LPACT2) %s"
          % ("ON: master key and signer loaded" if config.secure else "off"),
          file=sys.stderr)
    if config.host not in ("127.0.0.1", "localhost", "::1"):
        print("activate: reachable from other hosts -- terminate TLS in front",
              file=sys.stderr)

    def _stop(signum, frame):
        # One shutdown path for both ways out: Ctrl-C already raises this,
        # `systemctl stop` / `docker stop` send SIGTERM, and the batch has to
        # be flushed on either (see the `Store` docstring for the loss window).
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _stop)
    except (AttributeError, ValueError, OSError):
        pass                      # no SIGTERM here (Windows), or not main thread

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        # Whatever the batching still owes goes out on a clean stop. A SIGKILL
        # or a power cut is the documented loss window (`Store.FLUSH_SECONDS`).
        config.store.close()


if __name__ == "__main__":
    main()
