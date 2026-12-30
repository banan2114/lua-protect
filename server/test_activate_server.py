#!/usr/bin/env python3
"""Tests for the activation backend.

The point of most of these is not "the server answers 200" -- it is that the
bytes it produces are the bytes the module accepts. A lease that verifies here
but not in ox_activate() would only fail on a customer's machine, so the last
test hands the server's lease to the real module.

    python3 server/test_activate_server.py
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import activate_server as server  # noqa: E402

SECRET = bytes(range(32))
TAG = bytes.fromhex("deadbeefcafebabe")
FP = bytes.fromhex("1122334455667788")
HWID = bytes.fromhex("ab" * 16)
NONCE = bytes.fromhex("0011223344556677")
SIGN_SEED = bytes(range(100, 132))


# Everything `Config()` reads. A test that sets one of these has to put back
# what it found -- an unset variable must end up unset again, not "" -- and a
# test that sets none of them must not inherit somebody else's leftovers.
CONFIG_ENV_PREFIXES = ("ACTIVATION_", "LP_MASTER_KEY_")


def config_env_names():
    """The variables `Config()` reads that are set right now."""
    return [name for name in os.environ if name.startswith(CONFIG_ENV_PREFIXES)]


def take_env():
    """Take every variable `Config()` reads out and return what was there."""
    return {name: os.environ.pop(name) for name in config_env_names()}


def put_env_back(saved):
    """Undo `take_env()`: clear the prefixes, then restore exactly what it took."""
    for name in config_env_names():
        del os.environ[name]
    os.environ.update(saved)


class HermeticCase(unittest.TestCase):
    """A test that reads configuration starts from an empty environment.

    Anything a previous test leaves behind -- a store path in a tempdir that no
    longer exists, a deny list, a secret -- decides the result of whatever runs
    next. unittest's alphabetical order used to hide that; pytest's file order
    exposed it as four `SystemExit: no directory for ACTIVATION_STORE` failures.
    Inheriting this clears the prefixes before `setUp` and puts the exact prior
    state back (absence included) after the last cleanup.
    """

    def setUp(self):
        self.addCleanup(put_env_back, take_env())


def request_line(hwid=HWID, fp=FP, nonce=NONCE, tag=TAG, now=None):
    now = int(time.time()) if now is None else now
    return ("LPACT1 hwid=%s fp=%s nonce=%s tag=%s now=%d"
            % (hwid.hex(), fp.hex(), nonce.hex(), tag.hex(), now)).encode()


class LeaseFormat(unittest.TestCase):
    def test_lease_is_76_bytes_with_the_documented_layout(self):
        lease = server.issue_lease(SECRET, TAG, FP, HWID, NONCE, 1796421376)
        self.assertEqual(len(lease), server.LEASE_LEN)
        self.assertEqual(lease[0:3], b"LA1")
        self.assertEqual(lease[3], 0)
        self.assertEqual(lease[4:8], (1796421376).to_bytes(4, "little"))
        self.assertEqual(lease[8:12], b"\0\0\0\0")
        self.assertEqual(lease[12:20], FP)
        self.assertEqual(lease[20:36], HWID)
        self.assertEqual(lease[36:44], NONCE)

    def test_mac_is_hmac_over_the_first_44_bytes(self):
        lease = server.issue_lease(SECRET, TAG, FP, HWID, NONCE, 42)
        import hashlib
        import hmac
        key = hashlib.sha256(SECRET + b"LP1-activate" + TAG).digest()
        want = hmac.new(key, lease[:44], hashlib.sha256).digest()
        self.assertEqual(lease[44:], want)

    def test_another_tag_gives_another_key(self):
        a = server.issue_lease(SECRET, TAG, FP, HWID, NONCE, 1)
        b = server.issue_lease(SECRET, bytes(8), FP, HWID, NONCE, 1)
        self.assertNotEqual(a[44:], b[44:])


class SignedLease(unittest.TestCase):
    """Ed25519ph, RFC 8032 7.3: the one vector both implementations agree on."""

    SEED = bytes.fromhex(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
    PUBLIC = bytes.fromhex(
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
    SIGNATURE = bytes.fromhex(
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41"
        "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406")

    def test_public_key_matches_the_vector(self):
        self.assertEqual(server.signer_public(self.SEED), self.PUBLIC)

    def test_signature_matches_the_vector(self):
        # sign_lease appends to the lease it was given, so strip "abc" first.
        self.assertEqual(server.sign_lease(self.SEED, b"abc")[3:], self.SIGNATURE)

    def test_a_signed_lease_is_76_plus_64_bytes(self):
        lease = server.issue_lease(SECRET, TAG, FP, HWID, NONCE, 1796421376)
        signed = server.sign_lease(self.SEED, lease)
        self.assertEqual(len(signed), server.SIGNED_LEASE_LEN)
        self.assertEqual(signed[:server.LEASE_LEN], lease)
        # The signature is over the 76 bytes, not over the body: the module
        # verifies exactly that prefix. Checked by verifying it back.
        self.assertEqual(len(signed[server.LEASE_LEN:]), 64)
        self.assertTrue(server.verify_signature(self.PUBLIC, lease,
                                                signed[server.LEASE_LEN:]))

    def test_another_key_signs_differently(self):
        lease = server.issue_lease(SECRET, TAG, FP, HWID, NONCE, 1)
        other = server.sign_lease(bytes([7]) * 32, lease)
        self.assertNotEqual(other, server.sign_lease(self.SEED, lease))


class StoreDecisions(unittest.TestCase):
    """The approval flow, without a socket: the decisions the handler asks for."""

    def make(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "store.json")
        return server.Store(path, 600)

    def test_a_new_machine_is_pending_until_approved(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        self.assertEqual(store.decision(HWID, FP), server.E_PENDING)
        self.assertTrue(store.approve(HWID.hex()))
        self.assertIsNone(store.decision(HWID, FP))

    def test_denying_removes_an_approval_and_survives_a_reload(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex())
        store.deny(HWID.hex())
        self.assertEqual(store.decision(HWID, FP), server.E_DENIED)
        again = server.Store(store.path, 600)
        self.assertEqual(again.decision(HWID, FP), server.E_DENIED)
        self.assertNotIn(HWID.hex(), again.approvals)

    def test_approving_clears_a_previous_denial(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.deny(HWID.hex())
        store.approve(HWID.hex())
        self.assertIsNone(store.decision(HWID, FP))

    def test_a_revoked_build_outranks_an_approved_machine(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex())
        store.revoke(FP.hex())
        self.assertEqual(store.decision(HWID, FP), server.E_REVOKED)
        store.unrevoke(FP.hex())
        self.assertIsNone(store.decision(HWID, FP))

    def test_approving_a_machine_that_never_asked_is_an_error(self):
        store = self.make()
        self.assertFalse(store.approve("00" * 16))

    def test_the_request_log_keeps_the_first_and_counts_the_rest(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.note_request(HWID, FP, TAG, 2000)
        entry = store.snapshot()["requests"][HWID.hex()]
        self.assertEqual(entry["first"], 1000)
        self.assertEqual(entry["last"], 2000)
        self.assertEqual(entry["count"], 2)
        # No lease and no nonce are stored: the log is ids, not autorisation.
        self.assertEqual(set(entry), {"first", "last", "count", "fp", "tag"})

    def test_pending_is_the_set_not_yet_decided(self):
        store = self.make()
        other = bytes.fromhex("cd" * 16)
        store.note_request(HWID, FP, TAG, 1)
        store.note_request(other, FP, TAG, 1)
        store.approve(HWID.hex())
        self.assertEqual(store.snapshot()["pending"], [other.hex()])

    def test_a_timed_approval_expires_instead_of_waiting_forever(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        self.assertTrue(store.approve(HWID.hex(), days=1, now=1000))
        self.assertEqual(store.subscription_end(HWID), 1000 + 86400)
        # The last second of the subscription is still in; the next is out.
        self.assertIsNone(store.decision(HWID, FP, 1000 + 86400 - 1))
        self.assertEqual(store.decision(HWID, FP, 1000 + 86400), server.E_EXPIRED)

    def test_renewing_early_stacks_on_the_current_end(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex(), days=1, now=1000)
        # Renewing a day early must not throw the paid-for day away.
        store.approve(HWID.hex(), days=1, now=2000)
        self.assertEqual(store.subscription_end(HWID), 1000 + 2 * 86400)

    def test_renewing_after_expiry_starts_from_now(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex(), days=1, now=1000)
        store.approve(HWID.hex(), days=1, now=1000 + 10 * 86400)
        self.assertEqual(store.subscription_end(HWID), 1000 + 11 * 86400)

    def test_a_plain_approval_is_forever_and_clears_a_subscription(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex(), days=1, now=1000)
        store.approve(HWID.hex(), now=2000)
        self.assertEqual(store.subscription_end(HWID), 0)
        self.assertIsNone(store.decision(HWID, FP, 10 ** 10))

    def test_an_unapproved_machine_has_no_subscription_end(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        self.assertIsNone(store.subscription_end(HWID))

    def test_bad_subscription_lengths_are_refused(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        for bad in (0, -1, "30", True, float("nan"), server.MAX_SUBSCRIPTION_DAYS + 1):
            with self.assertRaises(ValueError):
                store.approve(HWID.hex(), days=bad, now=1000)

    def test_a_subscription_survives_a_reload(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex(), days=30, now=1000)
        again = server.Store(store.path, 600)
        self.assertEqual(again.subscription_end(HWID), 1000 + 30 * 86400)
        self.assertEqual(again.decision(HWID, FP, 1000 + 31 * 86400),
                         server.E_EXPIRED)
        self.assertEqual(again.snapshot()["subscriptions"][HWID.hex()],
                         1000 + 30 * 86400)

    def test_an_old_store_with_bare_approval_ids_still_loads(self):
        # Before timed subscriptions the store kept approvals as a list of
        # ids. Upgrading must not forget the customers already let in.
        import json
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "store.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"approvals": [HWID.hex().upper()]}, handle)
        store = server.Store(path, 600)
        self.assertEqual(store.approvals, {HWID.hex(): 0})
        self.assertIsNone(store.decision(HWID, FP, 10 ** 10))

    def test_an_expired_machine_leaves_the_pending_queue_for_its_own(self):
        store = self.make()
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex(), days=1, now=1000)
        snap = store.snapshot()
        self.assertNotIn(HWID.hex(), snap["pending"])
        self.assertIn(HWID.hex(), snap["subscriptions"])
        # snapshot() reads the wall clock (the test's 1000 is long past), so
        # the machine must show up as expired, waiting for a renewal.
        self.assertEqual(snap["expired"], [HWID.hex()])


class HoneypotStore(unittest.TestCase):
    """Canary hits: recorded, kept out of the customer queue, persisted."""

    def make(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "store.json")
        return server.Store(path, 600)

    def test_a_hit_records_who_presented_the_tag_and_when(self):
        store = self.make()
        store.note_honeypot(TAG, HWID, FP, 1000)
        store.note_honeypot(TAG, HWID, FP, 2000)
        hit = store.snapshot()["honeypots"][TAG.hex()]
        self.assertEqual(hit["first"], 1000)
        self.assertEqual(hit["last"], 2000)
        self.assertEqual(hit["count"], 2)
        self.assertEqual(hit["hwid"], HWID.hex())
        self.assertEqual(hit["fp"], FP.hex())

    def test_a_hit_never_enters_the_customer_queue(self):
        store = self.make()
        store.note_honeypot(TAG, HWID, FP, 1000)
        snap = store.snapshot()
        self.assertNotIn(HWID.hex(), snap["requests"])
        self.assertNotIn(HWID.hex(), snap["pending"])

    def test_hits_survive_a_reload(self):
        store = self.make()
        store.note_honeypot(TAG, HWID, FP, 1000)
        store.close()                       # batched: the clean stop writes it
        again = server.Store(store.path, 600)
        self.assertEqual(again.snapshot()["honeypots"][TAG.hex()]["count"], 1)


class RevocationFile(unittest.TestCase):
    def test_parses_comments_blanks_and_refuses_junk(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "revoke.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("# pulled 2026-12-04\n"
                         "1122334455667788\n"
                         "\n"
                         "not-a-fingerprint\n"
                         "AABBCCDDEEFF0011  # trailing note\n")
        found = server._read_revocations(path)
        self.assertEqual(found, {"1122334455667788", "aabbccddeeff0011"})

    def test_a_missing_file_is_an_empty_list(self):
        self.assertEqual(server._read_revocations("/nonexistent/revoke.txt"), set())


class AdminAccess(unittest.TestCase):
    """The three locks on the admin API, tested as the pieces they are.

    Config() reads the secret first, so each case needs a real one on disk;
    the rest of the environment is set explicitly so the test does not depend
    on the machine it runs on.
    """

    def config(self, **extra):
        import contextlib
        import io
        import tempfile
        folder = tempfile.mkdtemp()
        secret = os.path.join(folder, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(bytes(range(32)))
        saved = dict(os.environ)
        try:
            os.environ.clear()
            os.environ.update({"ACTIVATION_SECRET": secret})
            os.environ.update(extra)
            with contextlib.redirect_stderr(io.StringIO()):
                return server.Config()
        finally:
            os.environ.clear()
            os.environ.update(saved)

    def test_admin_mode_requires_a_token(self):
        with self.assertRaises(SystemExit) as caught:
            self.config(ACTIVATION_ADMIN="1")
        self.assertIn("ACTIVATION_ADMIN_TOKEN", str(caught.exception))

    def test_a_short_token_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            self.config(ACTIVATION_ADMIN="1", ACTIVATION_ADMIN_TOKEN="short")
        self.assertIn("too short", str(caught.exception))

    def test_a_public_admin_bind_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            self.config(ACTIVATION_ADMIN="1", ACTIVATION_ADMIN_TOKEN="x" * 32,
                        ACTIVATION_ADMIN_HOST="0.0.0.0")
        self.assertIn("loopback", str(caught.exception))

    def test_the_admin_port_is_off_unless_asked_for(self):
        self.assertFalse(self.config().admin_enabled)

    def test_approve_mode_is_parsed_and_unknown_values_mean_approve(self):
        self.assertTrue(self.config(ACTIVATION_APPROVE="approve").approve)
        self.assertFalse(self.config(ACTIVATION_APPROVE="open").approve)
        # Unknown values fail closed: they read as approve, never as open.
        self.assertTrue(self.config(ACTIVATION_APPROVE="nonsense").approve)

    def test_honeypot_tags_are_parsed(self):
        cfg = self.config(ACTIVATION_HONEYPOT_TAGS="0123456789abcdef, fedcba9876543210")
        self.assertEqual(cfg.honeypots, {"0123456789abcdef", "fedcba9876543210"})
        self.assertEqual(self.config().honeypots, set())

    def test_junk_honeypot_tags_are_refused(self):
        with self.assertRaises(SystemExit) as caught:
            self.config(ACTIVATION_HONEYPOT_TAGS="not-hex-at-all!!")
        self.assertIn("ACTIVATION_HONEYPOT_TAGS", str(caught.exception))


class AdminHandlerGuards(unittest.TestCase):
    """The per-request checks inside the handler, without binding a socket.

    _guard() is where the loopback-only rule is enforced a second time and
    where the Host header is checked; both are plain attributes of the request,
    so they can be exercised directly.
    """

    class Fake:
        pass

    def guard(self, peer, host, token="x" * 32):
        handler = self.Fake()
        handler.client_address = (peer, 1234)
        handler.headers = {"Host": host}
        handler.config = self.Fake()
        handler.config.admin_token = token.encode()
        replies = []
        handler._json = lambda code, payload: replies.append((code, payload))
        allowed = server.AdminHandler._guard(handler)
        return allowed, replies

    def test_a_non_loopback_peer_is_refused(self):
        allowed, replies = self.guard("203.0.113.9", "127.0.0.1")
        self.assertFalse(allowed)
        self.assertEqual(replies[0][0], 403)

    def test_a_forwarded_host_header_is_refused(self):
        allowed, replies = self.guard("127.0.0.1", "lic.example.com")
        self.assertFalse(allowed)
        self.assertEqual(replies[0], (403, {"error": "loopback host only"}))

    def test_a_missing_token_is_refused(self):
        handler = self.Fake()
        handler.client_address = ("127.0.0.1", 1)
        handler.headers = {"Host": "127.0.0.1"}
        handler.config = self.Fake()
        handler.config.admin_token = b"secret-token-value"
        replies = []
        handler._json = lambda code, payload: replies.append((code, payload))
        self.assertFalse(server.AdminHandler._guard(handler))
        self.assertEqual(replies[0][0], 401)

    def test_loopback_with_the_right_token_passes(self):
        handler = self.Fake()
        handler.client_address = ("127.0.0.1", 1)
        handler.headers = {"Host": "localhost:8081",
                           "Authorization": "Bearer " + "x" * 32}
        handler.config = self.Fake()
        handler.config.admin_token = ("x" * 32).encode()
        handler._json = lambda code, payload: self.fail("refused: %r" % (payload,))
        self.assertTrue(server.AdminHandler._guard(handler))


class RequestParsing(unittest.TestCase):
    def test_round_trip(self):
        got = server.parse_request(request_line())
        self.assertEqual(got["hwid"], HWID)
        self.assertEqual(got["fingerprint"], FP)
        self.assertEqual(got["nonce"], NONCE)
        self.assertEqual(got["tag"], TAG)

    def test_rejects_short_fields(self):
        with self.assertRaises(ValueError):
            server.parse_request(b"LPACT1 hwid=ab fp=1122334455667788 "
                                 b"nonce=0011223344556677 tag=deadbeefcafebabe now=1")

    def test_rejects_missing_clock(self):
        with self.assertRaises(ValueError):
            server.parse_request(b"LPACT1 hwid=" + b"ab" * 16 + b" fp=1122334455667788"
                                 b" nonce=0011223344556677 tag=deadbeefcafebabe")

    def test_rejects_garbage(self):
        for bad in (b"", b"hello", b"LPACT2 hwid=00 fp=00 nonce=00 tag=00 now=1"):
            with self.assertRaises(ValueError):
                server.parse_request(bad)

    # LPACT1 is held to the same three rules as LPACT2 (audit finding 6). With
    # six tokens and five required fields a malformed key can only survive by
    # displacing a required one, so each case below would have refused in
    # raw() before; now it refuses at the rule it broke.
    def line(self, *fields):
        return ("LPACT1 " + " ".join(fields)).encode()

    def hwid_field(self):
        return "hwid=" + HWID.hex()

    def test_a_well_formed_line_parses_to_the_same_dict(self):
        got = server.parse_request(self.line(
            self.hwid_field(), "fp=" + FP.hex(), "nonce=" + NONCE.hex(),
            "tag=" + TAG.hex(), "now=1700000000"))
        self.assertEqual(got, {"hwid": HWID, "fingerprint": FP, "nonce": NONCE,
                               "tag": TAG, "now": 1700000000})

    def test_rejects_a_key_without_a_separator(self):
        with self.assertRaises(ValueError) as caught:
            server.parse_request(self.line(
                self.hwid_field(), "fp=" + FP.hex(), "nonce=" + NONCE.hex(),
                "tag=" + TAG.hex(), "now"))
        self.assertEqual(str(caught.exception), server.E_MALFORMED)

    def test_rejects_a_duplicate_key(self):
        with self.assertRaises(ValueError) as caught:
            server.parse_request(self.line(
                self.hwid_field(), self.hwid_field(), "nonce=" + NONCE.hex(),
                "tag=" + TAG.hex(), "now=1"))
        self.assertEqual(str(caught.exception), server.E_MALFORMED)

    def test_rejects_an_unknown_key(self):
        with self.assertRaises(ValueError) as caught:
            server.parse_request(self.line(
                self.hwid_field(), "fp=" + FP.hex(), "nonce=" + NONCE.hex(),
                "tag=" + TAG.hex(), "fp2=" + FP.hex()))
        self.assertEqual(str(caught.exception), server.E_MALFORMED)

    def test_rejects_a_missing_required_field(self):
        with self.assertRaises(ValueError) as caught:
            server.parse_request(self.line(
                self.hwid_field(), "fp=" + FP.hex(), "nonce=" + NONCE.hex(),
                "echo=00", "now=1"))
        self.assertEqual(str(caught.exception), server.E_MALFORMED)


class Store(unittest.TestCase):
    def setUp(self):
        self.store = server.Store(None, window=600)
        self.now = int(time.time())

    def test_first_use_is_accepted_and_the_second_is_replay(self):
        self.assertIsNone(self.store.accept(NONCE, HWID, 0, self.now))
        self.assertEqual(self.store.accept(NONCE, HWID, 0, self.now), server.E_REPLAY)

    def test_a_different_nonce_from_the_same_machine_is_fine(self):
        self.assertIsNone(self.store.accept(NONCE, HWID, 0, self.now))
        self.assertIsNone(self.store.accept(b"\x01" * 8, HWID, 0, self.now))

    def test_quota_counts_machines_not_requests(self):
        self.assertIsNone(self.store.accept(NONCE, HWID, limit=2, now=self.now))
        self.assertIsNone(self.store.accept(b"\x01" * 8, HWID, limit=2, now=self.now))
        other = b"\xcd" * 16
        self.assertIsNone(self.store.accept(b"\x02" * 8, other, limit=2, now=self.now))
        third = b"\xef" * 16
        self.assertEqual(self.store.accept(b"\x03" * 8, third, limit=2, now=self.now),
                         server.E_QUOTA)

    def test_the_window_expires(self):
        self.assertIsNone(self.store.accept(NONCE, HWID, 0, self.now))
        later = self.now + self.store.window + 1
        self.assertIsNone(self.store.accept(NONCE, HWID, 0, later))

    def test_the_store_survives_a_restart(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "store.json")
        first = server.Store(path, window=600)
        self.assertIsNone(first.accept(NONCE, HWID, 0, self.now))
        second = server.Store(path, window=600)
        self.assertEqual(second.accept(NONCE, HWID, 0, self.now), server.E_REPLAY)

    def test_a_corrupt_store_refuses_to_start(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "store.json")
        with open(path, "wb") as handle:
            handle.write(b"{not json")
        # Failing closed is the point: starting empty would forget the deny and
        # revoke lists (a revoked build leases again) and the replay window.
        with self.assertRaises(server.StoreCorrupt):
            server.Store(path, window=600)


class StoreDurability(HermeticCase):
    """The store file is the one thing a restart cannot rebuild: deny/revoke
    decisions, approvals and the replay window live only there. So a file that
    exists but cannot be read must stop the server (with a copy kept for the
    operator), and every save must leave one usable previous generation."""

    def setUp(self):
        super().setUp()
        self.folder = tempfile.mkdtemp()
        self.path = os.path.join(self.folder, "store.json")
        self.addCleanup(shutil.rmtree, self.folder, True)

    def write(self, payload):
        with open(self.path, "wb") as handle:
            handle.write(payload)

    def read(self, path):
        with open(path, "rb") as handle:
            return handle.read()

    def quarantined(self):
        return sorted(name for name in os.listdir(self.folder)
                      if ".corrupt-" in name)

    def test_a_truncated_store_refuses_to_start_and_is_quarantined(self):
        broken = b'{"nonces": {"0011223344556677": 1000}, "approvals": ["ab'
        self.write(broken)
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=600)
        copy_path = caught.exception.copy_path
        self.assertTrue(copy_path and os.path.exists(copy_path))
        self.assertTrue(os.path.basename(copy_path).startswith("store.json.corrupt-"))
        # Byte for byte, and the original is still exactly where it was.
        self.assertEqual(self.read(copy_path), broken)
        self.assertEqual(self.read(self.path), broken)
        self.assertEqual(self.quarantined(), [os.path.basename(copy_path)])

    def test_repeated_starts_on_the_same_broken_file_keep_one_copy(self):
        # A systemd restart loop finds the same broken file every few seconds.
        # One copy of those bytes is the point; a new one per start would grow
        # without bound and would all be identical anyway.
        broken = b'{"nonces": {"0011223344556677": 1000}, "approvals": ["ab'
        self.write(broken)
        with self.assertRaises(server.StoreCorrupt) as first:
            server.Store(self.path, window=600)
        first_copy = first.exception.copy_path
        self.assertTrue(first_copy and os.path.exists(first_copy))
        for attempt in range(3):
            with self.subTest(attempt=attempt):
                with self.assertRaises(server.StoreCorrupt) as again:
                    server.Store(self.path, window=600)
                # The refusal names the copy that is already there ...
                self.assertEqual(again.exception.copy_path, first_copy)
                self.assertIn("not valid JSON", again.exception.reason)
                # ... and nothing new was written.
                self.assertEqual(self.quarantined(),
                                 [os.path.basename(first_copy)])
        self.assertEqual(self.read(first_copy), broken)   # the copy is intact
        self.assertEqual(self.read(self.path), broken)    # the store is untouched

    def test_a_copy_of_different_bytes_gets_its_own_quarantine(self):
        first_broken = b'{"nonces": '
        self.write(first_broken)
        with self.assertRaises(server.StoreCorrupt) as first:
            server.Store(self.path, window=600)
        # The file changed in between (a different truncation): not the same
        # bytes, so not the same corruption -- it earns its own copy, and the
        # older copy keeps its own bytes.
        second_broken = b'{"approvals": '
        self.write(second_broken)
        with self.assertRaises(server.StoreCorrupt) as second:
            server.Store(self.path, window=600)
        self.assertNotEqual(second.exception.copy_path,
                            first.exception.copy_path)
        self.assertEqual(sorted(self.quarantined()),
                         sorted([os.path.basename(first.exception.copy_path),
                                 os.path.basename(second.exception.copy_path)]))
        self.assertEqual(self.read(first.exception.copy_path), first_broken)
        self.assertEqual(self.read(second.exception.copy_path), second_broken)
        self.assertEqual(self.read(self.path), second_broken)

    def test_an_unreadable_old_copy_is_not_a_match(self):
        # Comparing against an old copy can fail (it was removed, replaced by a
        # directory, made unreadable). That is "no match", not an error: the
        # start still keeps a copy of the bytes it could not place.
        broken = b"{not json"
        self.write(broken)
        os.mkdir(os.path.join(self.folder, "store.json.corrupt-1"))
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=600)
        copy_path = caught.exception.copy_path
        self.assertTrue(copy_path and os.path.exists(copy_path))
        self.assertNotEqual(os.path.basename(copy_path),
                            "store.json.corrupt-1")
        self.assertEqual(self.read(copy_path), broken)

    def test_json_that_is_not_an_object_refuses_to_start(self):
        for payload in (b'["abababababababababababababababab"]', b'"approvals"',
                        b"42", b"null", b"true"):
            with self.subTest(payload=payload):
                self.write(payload)
                with self.assertRaises(server.StoreCorrupt) as caught:
                    server.Store(self.path, window=600)
                self.assertIn("root", caught.exception.reason)
                self.assertEqual(self.read(caught.exception.copy_path), payload)

    def test_a_root_object_with_unusable_fields_refuses_to_start(self):
        payload = b'{"nonces": ["0011223344556677"]}'
        self.write(payload)
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=600)
        self.assertIn("structure", caught.exception.reason)
        self.assertEqual(self.read(caught.exception.copy_path), payload)

    def test_an_unreadable_store_refuses_to_start(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root reads a mode-000 file; the OSError branch needs a normal user")
        self.write(b'{"approvals": ["abababababababababababababababab"]}')
        os.chmod(self.path, 0)
        self.addCleanup(os.chmod, self.path, 0o600)
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=600)
        # The copy cannot be made from a file we may not read; that is said in
        # the reason rather than being allowed to mask the refusal.
        self.assertIsNone(caught.exception.copy_path)
        self.assertIn("copy failed", caught.exception.reason)

    def test_a_missing_store_starts_empty_and_writes_nothing(self):
        store = server.Store(self.path, window=600)
        self.assertEqual((store.nonces, store.machines, store.approvals), ({}, {}, {}))
        self.assertEqual((store.denied, store.revoked, store.requests), (set(), set(), {}))
        self.assertFalse(os.path.exists(self.path))

    def test_the_backup_holds_the_previous_state_byte_for_byte(self):
        store = server.Store(self.path, window=600)
        store.note_request(HWID, FP, TAG, 1000)
        store.close()                                     # save 1 (batched)
        first = self.read(self.path)
        store.approve(HWID.hex())                        # save 2
        second = self.read(self.path)
        self.assertNotEqual(first, second)
        self.assertEqual(self.read(self.path + ".bak"), first)
        store.revoke(FP.hex())                            # save 3
        # One generation only: .bak is save 2, nothing older is kept around.
        self.assertEqual(self.read(self.path + ".bak"), second)
        self.assertEqual([n for n in os.listdir(self.folder) if n.endswith(".bak")],
                         ["store.json.bak"])

    def test_the_saved_file_is_valid_json_and_says_what_it_holds(self):
        store = server.Store(self.path, window=600)
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex())
        data = json.loads(self.read(self.path))
        self.assertIn(HWID.hex(), data["approvals"])
        self.assertIn(HWID.hex(), data["requests"])
        self.assertFalse([n for n in os.listdir(self.folder) if n.endswith(".tmp")])

    def test_a_restored_backup_starts_and_keeps_the_approvals(self):
        store = server.Store(self.path, window=600)
        store.note_request(HWID, FP, TAG, 1000)
        store.approve(HWID.hex())
        store.note_request(HWID, FP, TAG, 1100)
        store.close()                                     # so .bak carries the approval
        self.write(b'{"nonces": {"0011')                 # crash mid-write, say
        with self.assertRaises(server.StoreCorrupt):
            server.Store(self.path, window=600)
        os.replace(self.path + ".bak", self.path)        # the documented fix
        restored = server.Store(self.path, window=600)
        self.assertIn(HWID.hex(), restored.approvals)
        self.assertIsNone(restored.decision(HWID, FP))   # approved: no refusal

    def test_main_exits_1_on_a_corrupt_store_without_serving(self):
        secret = os.path.join(self.folder, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(bytes(range(32)))
        self.write(b'{"nonces":')
        # HermeticCase already took every knob out: main() is reached with
        # only the ones this test means to set. (This used to snapshot the
        # prefix itself, in a loop that walked the names it had saved -- an
        # empty dict when nothing was set, so the six it installed stayed
        # behind and the next pytest run died on a deleted store path.)
        os.environ["ACTIVATION_SECRET"] = secret
        os.environ["ACTIVATION_STORE"] = self.path
        # Ports that would fail loudly if the server got as far as binding.
        os.environ["ACTIVATION_HOST"] = "127.0.0.1"
        os.environ["ACTIVATION_PORT"] = "1"
        os.environ["ACTIVATION_ADMIN_PORT"] = "0"
        os.environ["ACTIVATION_APPROVE"] = "open"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                server.main()
        self.assertEqual(caught.exception.code, 1)
        text = err.getvalue()
        copy_path = os.path.join(self.folder, self.quarantined()[0])
        self.assertIn(self.path, text)
        self.assertIn(copy_path, text)
        self.assertIn("%s.bak" % self.path, text)
        self.assertIn("refusing to start empty", text)


class StoreBatching(HermeticCase):
    """What reaches the disk when: the batching half of the store split.

    The snapshot is bookkeeping (counters, the request log, honeypots) and may
    trail memory by `FLUSH_SECONDS`/`FLUSH_EVENTS`; the replay window may not
    (see `StoreReplayLog`). These tests pin both sides of that line.
    """

    def setUp(self):
        super().setUp()
        self.folder = tempfile.mkdtemp()
        self.path = os.path.join(self.folder, "store.json")
        self.addCleanup(shutil.rmtree, self.folder, True)

    def store(self, **knobs):
        store = server.Store(self.path, window=600)
        for name, value in knobs.items():
            setattr(store, name, value)
        return store

    def test_a_mutation_does_not_rewrite_the_store_every_time(self):
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=1000)
        for step in range(5):
            store.note_request(HWID, FP, TAG, 1000 + step)
        self.assertEqual(store._saves, 0)
        self.assertFalse(os.path.exists(self.path))
        store.close()                       # the clean stop writes what it owes
        self.assertEqual(store._saves, 1)
        self.assertTrue(os.path.exists(self.path))

    def test_the_event_threshold_writes_the_snapshot(self):
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=3)
        store.note_request(HWID, FP, TAG, 1000)
        store.note_honeypot(TAG, HWID, FP, 1001)
        self.assertEqual(store._saves, 0)
        store.note_request(HWID, FP, TAG, 1002)      # third event: the batch is due
        self.assertEqual(store._saves, 1)

    def test_the_time_window_writes_the_snapshot(self):
        store = self.store(FLUSH_SECONDS=0, FLUSH_EVENTS=1000)
        store.note_request(HWID, FP, TAG, 1000)
        store.note_request(HWID, FP, TAG, 1001)
        self.assertEqual(store._saves, 2)

    def test_an_admin_decision_is_written_at_once(self):
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=1000)
        store.note_request(HWID, FP, TAG, 1000)
        self.assertTrue(store.approve(HWID.hex()))
        data = json.loads(self.read(self.path))
        self.assertIn(HWID.hex(), data["approvals"])
        self.assertIn(HWID.hex(), data["requests"])

    def test_a_kill_keeps_the_nonce_and_loses_later_bookkeeping(self):
        # The defined loss window, narrowed on 2026-12-30: a kill keeps the
        # accepted nonce (fsynced append before the reply) and loses everything
        # the batch still owes. It used to lose the request-log entry too; a NEW
        # machine now forces a snapshot (the quota is counted in distinct
        # machines, and a forgotten one registers again for free), so the window
        # only covers bookkeeping written after that machine was already known.
        # This test holds the machine known first, which is what isolates the
        # part that is still batched.
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=1000)
        store.machines[HWID.hex()] = 1            # known: no snapshot on accept
        self.assertIsNone(store.accept(NONCE, HWID, 0, int(time.time())))
        store.note_request(HWID, FP, TAG, 1000)   # after the accept: batched
        del store                            # no close(): a kill, not a stop
        again = server.Store(self.path, window=600)
        self.assertIn(NONCE.hex(), again.nonces)
        self.assertEqual(again.requests, {})

    def test_a_new_machine_is_in_the_snapshot_before_the_reply(self):
        # A crash right after the reply, with no close() and no batch flush,
        # must not forget the machine: the quota would let it register again
        # and the cap would be a suggestion.
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=1000)
        self.assertIsNone(store.accept(NONCE, HWID, 0, int(time.time())))
        del store                            # no close(): a kill, not a stop
        again = server.Store(self.path, window=600)
        self.assertEqual(again.machines.get(HWID.hex()), 1)
        self.assertIn(NONCE.hex(), again.nonces)
        # ... and the count keeps counting: a second lease for the same machine
        # is a number, not a new machine.
        self.assertIsNone(again.accept(b"\x07" * 8, HWID, 0, int(time.time())))
        again.close()
        third = server.Store(self.path, window=600)
        self.assertEqual(third.machines.get(HWID.hex()), 2)
        self.assertEqual(len(third.machines), 1)

    def test_a_clean_stop_makes_the_bookkeeping_durable(self):
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=1000)
        store.note_request(HWID, FP, TAG, 1000)
        store.close()
        again = server.Store(self.path, window=600)
        self.assertEqual(again.requests[HWID.hex()]["count"], 1)

    def test_a_hundred_activations_on_a_ten_thousand_machine_store(self):
        # Loose on purpose: this is a smoke test for the shape of the cost, not
        # a benchmark (that is server/bench_store.py). It fails only if the
        # per-activation path went back to full rewrites -- 100 of those at
        # 10k machines is ~4 s even on a fast disk.
        store = self.store(FLUSH_SECONDS=3600, FLUSH_EVENTS=100000)
        for index in range(10000):
            store.machines["%032x" % index] = 1
            store.requests["%032x" % index] = {"first": 1000, "last": 1000,
                                               "count": 1, "fp": FP.hex(),
                                               "tag": TAG.hex()}
        start = time.monotonic()
        for index in range(100):
            self.assertIsNone(store.accept(bytes.fromhex("%016x" % index),
                                           HWID, 0, int(time.time())))
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 2.0, "100 activations took %.2fs" % elapsed)

    def read(self, path):
        with open(path, "rb") as handle:
            return handle.read()


class StoreCleanStop(HermeticCase):
    """A stop signal is a clean stop: the batch goes out before the exit.

    `systemctl stop` and `docker stop` send SIGTERM, which used to end the
    process where it stood (exit status -15, whatever the batch held lost).
    The handler routes it through the same `finally` as Ctrl-C, and exit
    status 0 is the proof it ran -- a killed interpreter would not report 0.
    """

    def setUp(self):
        super().setUp()
        self.folder = tempfile.mkdtemp(prefix="lp-stop-")
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.path = os.path.join(self.folder, "store.json")
        self.secret = os.path.join(self.folder, "secret.key")
        with open(self.secret, "wb") as handle:
            handle.write(bytes(range(32)))
        os.chmod(self.secret, 0o600)

    @unittest.skipIf(sys.platform == "win32",
                     "no SIGTERM delivery on Windows; the server is POSIX-deployed")
    def test_sigterm_flushes_the_batch_before_the_process_goes(self):
        import signal
        import socket
        import subprocess
        import urllib.request
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        env = dict(os.environ)
        env.update({"ACTIVATION_SECRET": self.secret, "ACTIVATION_STORE": self.path,
                    "ACTIVATION_HOST": "127.0.0.1", "ACTIVATION_PORT": str(port),
                    "ACTIVATION_APPROVE": "open"})
        child = subprocess.Popen([sys.executable, server.__file__], env=env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                 text=True)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        self.addCleanup(child.stderr.close)
        base = "http://127.0.0.1:%d" % port
        deadline = time.monotonic() + 30
        while True:
            try:
                with urllib.request.urlopen(base + "/health", timeout=1):
                    break
            except OSError:
                if child.poll() is not None or time.monotonic() > deadline:
                    self.fail("the server did not come up: %s" % child.stderr.read())
                time.sleep(0.05)
        body = request_line(now=int(time.time()))          # already bytes
        request = urllib.request.Request(base + "/activate", data=body)
        with urllib.request.urlopen(request, timeout=10) as reply:
            answer = reply.read().decode()
        self.assertIn("LPACT1 lease=", answer)
        child.send_signal(signal.SIGTERM)
        child.wait(timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr.read())
        again = server.Store(self.path, window=600)
        self.assertEqual(again.requests[HWID.hex()]["count"], 1)
        self.assertEqual(again.machines[HWID.hex()], 1)
        self.assertIn(NONCE.hex(), again.nonces)
        # The snapshot absorbed the log on the way out, so nothing is owed.
        self.assertFalse(os.path.exists(self.path + ".nonces")
                         and os.path.getsize(self.path + ".nonces"))


class StoreReplayLog(HermeticCase):
    """The append-only nonce log: what a crash may tear, and what it may not.

    Only the last line can be half-written, so that tail is dropped and the
    file truncated back to the last whole record; anything unreadable before
    it is corruption, with the same copy-and-refuse rule as the snapshot.
    """

    def setUp(self):
        super().setUp()
        self.folder = tempfile.mkdtemp()
        self.path = os.path.join(self.folder, "store.json")
        self.log = self.path + ".nonces"
        self.addCleanup(shutil.rmtree, self.folder, True)

    def record(self, key=NONCE.hex(), stamp=1000):
        return json.dumps({"k": key, "v": stamp}) + "\n"

    def read(self, path):
        with open(path, "rb") as handle:
            return handle.read()

    def quarantined(self):
        return sorted(name for name in os.listdir(self.folder) if ".corrupt-" in name)

    def test_an_accepted_nonce_survives_a_kill_without_a_snapshot(self):
        store = server.Store(self.path, window=86400)
        store.FLUSH_SECONDS = 3600                         # keep the snapshot owed
        # A known machine, so accept() does not force the new-machine snapshot
        # and the log alone is what carries the nonce across the kill.
        store.machines[HWID.hex()] = 1
        self.assertIsNone(store.accept(NONCE, HWID, 0, int(time.time())))
        self.assertFalse(os.path.exists(self.path))        # no snapshot yet
        self.assertIn(NONCE.hex(), self.read(self.log).decode())
        del store
        again = server.Store(self.path, window=86400)
        self.assertIn(NONCE.hex(), again.nonces)
        self.assertEqual(again.accept(NONCE, HWID, 0, int(time.time())),
                         server.E_REPLAY)

    def test_the_log_entry_is_made_durable_when_the_append_creates_it(self):
        # A new file's *name* is a directory entry: fsyncing the file alone
        # leaves a crash able to take the whole log with it, which is the one
        # nonce loss this write exists to prevent. Pinned by watching the
        # directory fsync itself -- there is no portable way to observe it.
        calls = []
        real = server._fsync_dir
        server._fsync_dir = calls.append
        self.addCleanup(setattr, server, "_fsync_dir", real)
        store = server.Store(self.path, window=86400)
        store.FLUSH_SECONDS = 3600              # keep the snapshot out of the way
        store.machines[HWID.hex()] = 1          # known: no new-machine snapshot
        folder = os.path.dirname(os.path.abspath(self.log))
        self.assertIsNone(store.accept(NONCE, HWID, 0, int(time.time())))
        self.assertEqual(calls, [folder])
        # The entry exists now: further appends must not pay for it again.
        self.assertIsNone(store.accept(b"\x05" * 8, HWID, 0, int(time.time())))
        self.assertEqual(calls, [folder])

    def test_a_snapshot_truncates_the_log_it_absorbed(self):
        store = server.Store(self.path, window=86400)
        store.accept(NONCE, HWID, 0, int(time.time()))
        store.close()
        self.assertEqual(self.read(self.log), b"")
        again = server.Store(self.path, window=86400)
        self.assertIn(NONCE.hex(), again.nonces)           # from the snapshot now

    def test_a_torn_tail_is_dropped_and_truncated(self):
        good = self.record(stamp=int(time.time())).encode()
        with open(self.log, "wb") as handle:
            handle.write(good + b'{"k": "0011')            # crash mid-append
        store = server.Store(self.path, window=86400)
        self.assertIn(NONCE.hex(), store.nonces)           # the whole record stands
        self.assertEqual(self.read(self.log), good)        # the half one is gone
        # ... and a later append now follows a whole record, not a torn one.
        self.assertIsNone(store.accept(b"\x02" * 8, HWID, 0, int(time.time())))
        again = server.Store(self.path, window=86400)
        self.assertIn((b"\x02" * 8).hex(), again.nonces)

    def test_an_unreadable_line_before_the_tail_refuses_to_start(self):
        good = self.record(stamp=int(time.time())).encode()
        broken = b"not json\n" + good
        with open(self.log, "wb") as handle:
            handle.write(broken)
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=86400)
        self.assertIn("line 1", caught.exception.reason)
        self.assertEqual(caught.exception.path, self.log)
        self.assertTrue(caught.exception.hint and self.log in caught.exception.hint)
        self.assertEqual(self.read(caught.exception.copy_path), broken)
        self.assertEqual(self.read(self.log), broken)       # left where it is

    def test_a_last_record_that_lost_its_newline_is_terminated(self):
        # The write can tear between the JSON and the newline. The record
        # itself is whole, so it is kept -- and the line is closed off, or the
        # next append would land behind it (a log no start can read).
        now = int(time.time())
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write(self.record(stamp=now).rstrip("\n"))
        store = server.Store(self.path, window=86400)
        self.assertEqual(store.nonces, {NONCE.hex(): now})
        self.assertEqual(self.read(self.log), self.record(stamp=now).encode())
        self.assertIsNone(store.accept(b"\x04" * 8, HWID, 0, now))
        again = server.Store(self.path, window=86400)
        self.assertIn((b"\x04" * 8).hex(), again.nonces)
        self.assertIn(NONCE.hex(), again.nonces)

    def test_a_complete_line_of_the_wrong_shape_is_corruption(self):
        good = self.record(stamp=int(time.time())).encode()
        with open(self.log, "wb") as handle:
            handle.write(good + b'{"k": 5, "v": 1}\n')
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=86400)
        self.assertIn("line 2", caught.exception.reason)
        self.assertIn("not a nonce record", caught.exception.reason)

    def test_a_corrupt_log_is_quarantined_once(self):
        with open(self.log, "wb") as handle:
            handle.write(b"junk\nmore junk\n")
        with self.assertRaises(server.StoreCorrupt) as first:
            server.Store(self.path, window=86400)
        with self.assertRaises(server.StoreCorrupt) as again:
            server.Store(self.path, window=86400)
        self.assertEqual(first.exception.copy_path, again.exception.copy_path)
        self.assertEqual(self.quarantined(),
                         [os.path.basename(first.exception.copy_path)])

    def test_records_older_than_the_window_are_not_replayed(self):
        with open(self.log, "wb") as handle:
            handle.write(self.record(stamp=int(time.time()) - 86400).encode())
        store = server.Store(self.path, window=600)
        self.assertEqual(store.nonces, {})

    def test_replaying_a_record_the_snapshot_already_holds_is_harmless(self):
        now = int(time.time())
        store = server.Store(self.path, window=86400)
        self.assertIsNone(store.accept(NONCE, HWID, 0, now))
        store.close()                                # snapshot has it, log empty
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write(self.record(stamp=now))     # the truncation lagged a crash
        again = server.Store(self.path, window=86400)
        self.assertEqual(again.nonces, {NONCE.hex(): now})
        self.assertEqual(again.machines[HWID.hex()], 1)   # not counted twice

    def test_a_store_written_before_the_log_still_loads(self):
        # Migration: the snapshot format did not change, so an old store is a
        # snapshot with no log beside it. It loads, and the first accept starts
        # the log.
        old = {"nonces": {NONCE.hex(): 1000},
               "machines": {HWID.hex(): 1},
               "approvals": {HWID.hex(): 0},
               "denied": [], "revoked": [FP.hex()],
               "requests": {HWID.hex(): {"first": 900, "last": 1000, "count": 1,
                                         "fp": FP.hex(), "tag": TAG.hex()}},
               "honeypots": {}}
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(old, handle)
        store = server.Store(self.path, window=600)
        self.assertEqual(store.machines[HWID.hex()], 1)
        self.assertEqual(store.revoked, {FP.hex()})
        self.assertFalse(os.path.exists(self.log))
        self.assertIsNone(store.accept(b"\x03" * 8, HWID, 0, int(time.time())))
        self.assertTrue(os.path.exists(self.log))
        again = server.Store(self.path, window=600)
        self.assertIn((b"\x03" * 8).hex(), again.nonces)


class StoreStrictShapes(unittest.TestCase):
    """Only the shapes `Store._save` writes may load.

    The independent audit found the loader guessing: approvals of the wrong
    type became `{}`, an unreadable approval value was skipped, `denied` as a
    string became a set of single characters -- so no real fingerprint matched
    and revoked builds leased again -- and `denied` as a dict or `[123]` loaded
    as keys/elements that match nothing either. Every present field now has to
    be right or the server refuses to start on the file (StoreCorrupt with the
    byte-for-byte copy), the same rule nonces and machines already had.
    """

    # A second machine, so a deny row and an approval row can differ.
    OTHER = bytes.fromhex("cd" * 16)

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.path = os.path.join(self.folder, "store.json")
        self.addCleanup(shutil.rmtree, self.folder, True)

    def good(self):
        """A store with one row in every field, in the shape `_save` writes."""
        return {
            "nonces": {NONCE.hex(): 1000},
            "machines": {HWID.hex(): 1},
            "approvals": {HWID.hex(): 0},
            "denied": [self.OTHER.hex()],
            "revoked": [FP.hex()],
            "requests": {HWID.hex(): {"first": 900, "last": 1000, "count": 2,
                                      "fp": FP.hex(), "tag": TAG.hex()}},
            "honeypots": {TAG.hex(): {"first": 900, "last": 1000, "count": 1,
                                      "hwid": HWID.hex(), "fp": FP.hex()}},
        }

    def load(self, data):
        """Write `data` as the store file and return the bytes written."""
        payload = json.dumps(data).encode()
        with open(self.path, "wb") as handle:
            handle.write(payload)
        return payload

    def refuses(self, data, needle):
        """`data` must stop the store, naming `needle`, copy kept byte for byte."""
        payload = self.load(data)
        with self.assertRaises(server.StoreCorrupt) as caught:
            server.Store(self.path, window=600)
        self.assertIn(needle, caught.exception.reason)
        copy_path = caught.exception.copy_path
        self.assertTrue(copy_path and os.path.exists(copy_path))
        with open(copy_path, "rb") as handle:
            self.assertEqual(handle.read(), payload)      # byte for byte
        with open(self.path, "rb") as handle:
            self.assertEqual(handle.read(), payload)      # original untouched
        return caught.exception

    def test_the_shape_the_loader_accepts_is_the_shape_save_writes(self):
        # If `_save` ever grows or renames a field, this fails here instead of
        # at the first restart on a real store.
        store = server.Store(self.path, window=600)
        store.note_request(HWID, FP, TAG, 900)
        store.note_honeypot(TAG, HWID, FP, 950)
        store.approve(HWID.hex(), days=30, now=1000)
        store.accept(NONCE, HWID, 0, 1000)
        store.revoke(FP.hex())
        with open(self.path, "rb") as handle:
            data = json.loads(handle.read())
        self.assertEqual(sorted(data), ["approvals", "denied", "honeypots",
                                        "machines", "nonces", "requests",
                                        "revoked"])
        self.assertEqual(sorted(data["requests"][HWID.hex()]),
                         ["count", "first", "fp", "last", "tag"])
        self.assertEqual(sorted(data["honeypots"][TAG.hex()]),
                         ["count", "first", "fp", "hwid", "last"])

    def test_a_full_store_round_trips_through_save_and_load(self):
        store = server.Store(self.path, window=600)
        store.note_request(self.OTHER, FP, TAG, 800)
        store.deny(self.OTHER.hex())
        store.note_request(HWID, FP, TAG, 900)
        store.note_honeypot(TAG, HWID, FP, 950)
        store.approve(HWID.hex(), days=30, now=1000)
        store.revoke(FP.hex())
        self.assertIsNone(store.accept(NONCE, HWID, 0, 1000))
        store.close()                       # batched: the clean stop writes it
        again = server.Store(self.path, window=600)
        for field in ("nonces", "machines", "approvals", "denied", "revoked",
                      "requests", "honeypot_hits"):
            with self.subTest(field=field):
                self.assertEqual(getattr(again, field), getattr(store, field))

    def test_the_baseline_shape_loads(self):
        self.load(self.good())
        store = server.Store(self.path, window=600)
        self.assertEqual(store.nonces, {NONCE.hex(): 1000})
        self.assertEqual(store.machines, {HWID.hex(): 1})
        self.assertEqual(store.approvals, {HWID.hex(): 0})
        self.assertEqual(store.denied, {self.OTHER.hex()})
        self.assertEqual(store.revoked, {FP.hex()})
        self.assertEqual(store.requests[HWID.hex()]["count"], 2)
        self.assertEqual(store.honeypot_hits[TAG.hex()]["count"], 1)
        # And it still means what it says: approved, denied, revoked.
        self.assertIsNone(store.decision(HWID, TAG, 10 ** 10))
        self.assertEqual(store.decision(self.OTHER, TAG, 10 ** 10),
                         server.E_DENIED)
        self.assertEqual(store.decision(HWID, FP, 10 ** 10), server.E_REVOKED)

    def test_the_bare_list_of_approvals_still_loads(self):
        # The pre-subscription shape, ids in any case: forever grants, and the
        # fields that were not written yet default to empty.
        self.load({"approvals": [HWID.hex().upper()]})
        store = server.Store(self.path, window=600)
        self.assertEqual(store.approvals, {HWID.hex(): 0})
        self.assertEqual((store.denied, store.revoked), (set(), set()))
        self.assertIsNone(store.decision(HWID, FP, 10 ** 10))

    def test_approvals_of_the_wrong_type_are_refused(self):
        for bad in ("abababababababababababababababab",   # a string
                    42,                                    # a number
                    None,                                  # null
                    True,                                  # a bool
                    [1, 2],                                # list of numbers
                    ["ok", 5],                             # mixed list
                    [None]):
            with self.subTest(approvals=bad):
                data = self.good()
                data["approvals"] = bad
                self.refuses(data, "approvals")

    def test_an_approval_value_that_is_not_an_integer_is_refused(self):
        # These used to be `int(value)`-coerced ("30" -> 30 days from epoch)
        # or skipped by the `continue`; both silently changed who is let in.
        for bad in ("30", 30.5, True, False, None, [0], {"until": 30}):
            with self.subTest(value=bad):
                data = self.good()
                data["approvals"] = {HWID.hex(): bad}
                self.refuses(data, "approvals[%s]" % HWID.hex())

    def test_denied_or_revoked_of_the_wrong_shape_is_refused(self):
        cases = (
            ("denied", "ab" * 16),     # a string -> used to be a set of chars
            ("denied", {"ab" * 16: 1}),  # a dict -> used to be its keys
            ("denied", [123]),         # a number in the list
            ("denied", [None]),
            ("denied", {"a": "b"}),    # an object, not a list
            ("revoked", "11" * 8),     # the same holes, same field shape
            ("revoked", {}),
            ("revoked", [11223344]),
            ("revoked", [True]),
        )
        for field, bad in cases:
            with self.subTest(field=field, value=bad):
                data = self.good()
                data[field] = bad
                self.refuses(data, field)

    def test_nonces_or_machines_values_that_are_not_integers_are_refused(self):
        for field in ("nonces", "machines"):
            for bad in ("1000", 1000.5, True, None, [1000], {"when": 1000}):
                with self.subTest(field=field, value=bad):
                    data = self.good()
                    key = NONCE.hex() if field == "nonces" else HWID.hex()
                    data[field] = {key: bad}
                    self.refuses(data, "%s[%s]" % (field, key))
            with self.subTest(field=field, value="not an object"):
                data = self.good()
                data[field] = [NONCE.hex()]
                self.refuses(data, "%s is list" % field)

    def test_a_request_row_of_the_wrong_shape_is_refused(self):
        cases = {
            "not an object": "x",
            "a missing field": {"last": 1000, "count": 2,
                                "fp": FP.hex(), "tag": TAG.hex()},
            "a string count": {"first": 900, "last": 1000, "count": "2",
                               "fp": FP.hex(), "tag": TAG.hex()},
            "a bool first": {"first": True, "last": 1000, "count": 2,
                             "fp": FP.hex(), "tag": TAG.hex()},
            "a numeric fp": {"first": 900, "last": 1000, "count": 2,
                             "fp": 11223344, "tag": TAG.hex()},
            "an extra field": {"first": 900, "last": 1000, "count": 2,
                               "fp": FP.hex(), "tag": TAG.hex(),
                               "note": "hand-edited"},
        }
        for name, row in cases.items():
            with self.subTest(case=name):
                data = self.good()
                data["requests"] = {HWID.hex(): row}
                self.refuses(data, "requests[%s]" % HWID.hex())

    def test_a_honeypot_row_of_the_wrong_shape_is_refused(self):
        cases = {
            "not an object": 7,
            "a missing field": {"last": 1000, "count": 1,
                                "hwid": HWID.hex(), "fp": FP.hex()},
            "a float count": {"first": 900, "last": 1000, "count": 1.0,
                              "hwid": HWID.hex(), "fp": FP.hex()},
            "a numeric hwid": {"first": 900, "last": 1000, "count": 1,
                               "hwid": 1234, "fp": FP.hex()},
        }
        for name, row in cases.items():
            with self.subTest(case=name):
                data = self.good()
                data["honeypots"] = {TAG.hex(): row}
                self.refuses(data, "honeypots[%s]" % TAG.hex())


class NonceWindow(HermeticCase):
    """A window shorter than the lease is a hole: each request is re-stamped
    with a fresh expiry, so a captured request line replayed after the window
    mints a new lease. The default has to cover the lease it protects."""

    def setUp(self):
        super().setUp()          # ACTIVATION_NONCE_WINDOW/DAYS/STORE: all gone
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"k" * 32)
        self.addCleanup(os.unlink, handle.name)
        os.environ["ACTIVATION_SECRET"] = handle.name

    def test_the_default_window_covers_the_lease(self):
        os.environ["ACTIVATION_DAYS"] = "1"
        cfg = server.Config()
        self.assertEqual(cfg.store.window, 86400)

    def test_a_shorter_explicit_window_is_raised(self):
        os.environ["ACTIVATION_DAYS"] = "1"
        os.environ["ACTIVATION_NONCE_WINDOW"] = "600"
        import contextlib
        import io as textio
        err = textio.StringIO()
        with contextlib.redirect_stderr(err):
            cfg = server.Config()
        self.assertEqual(cfg.store.window, 86400)
        self.assertIn("shorter than", err.getvalue())

    def test_a_longer_window_is_left_alone(self):
        os.environ["ACTIVATION_DAYS"] = "1"
        os.environ["ACTIVATION_NONCE_WINDOW"] = "172800"
        self.assertEqual(server.Config().store.window, 172800)


class Limiter(unittest.TestCase):
    def test_burst_then_refuse_then_refill(self):
        limiter = server.Limiter(rate=2.0, burst=3)
        for i in range(3):
            self.assertTrue(limiter.allow("1.2.3.4", 100.0), "burst #%d" % i)
        self.assertFalse(limiter.allow("1.2.3.4", 100.0), "a fourth request passed")
        # One token every 0.5 s at rate 2: after that much time, one more.
        self.assertTrue(limiter.allow("1.2.3.4", 100.6))
        self.assertFalse(limiter.allow("1.2.3.4", 100.6))

    def test_one_client_cannot_spend_another_s_budget(self):
        limiter = server.Limiter(rate=1.0, burst=1)
        self.assertTrue(limiter.allow("10.0.0.1", 1.0))
        self.assertFalse(limiter.allow("10.0.0.1", 1.0))
        self.assertTrue(limiter.allow("10.0.0.2", 1.0))

    def test_zero_rate_means_no_limit(self):
        limiter = server.Limiter(rate=0.0, burst=1)
        for _ in range(100):
            self.assertTrue(limiter.allow("10.0.0.1", 1.0))


class Revocation(HermeticCase):
    def test_a_denied_fingerprint_is_refused_before_the_store(self):
        import contextlib
        import io as textio
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"k" * 32)
        self.addCleanup(os.unlink, handle.name)
        os.environ["ACTIVATION_SECRET"] = handle.name
        os.environ["ACTIVATION_DENY_FP"] = FP.hex()
        cfg = server.Config()
        self.assertIn(FP.hex(), cfg.deny)
        # A denied build must not consume a nonce: the same request works once
        # the build is no longer denied, which would be impossible if the store
        # had already recorded the nonce.
        self.assertIsNone(cfg.store.accept(NONCE, HWID, 0, int(time.time())))

    def test_a_malformed_deny_list_is_refused_at_start(self):
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"k" * 32)
        os.environ["ACTIVATION_SECRET"] = handle.name
        self.addCleanup(os.unlink, handle.name)
        for bad in ("abc", "zz" * 8, "0" * 17):
            os.environ["ACTIVATION_DENY_FP"] = bad
            with self.assertRaises(SystemExit):
                server.Config()


class SecureOnlineProbe(HermeticCase):
    """LPACT2 over a real socket: activation, then one secure package fetch.

    These are the server halves of T4 (a tampered wrap/package is refused), T5
    (a replay is refused) and T6 (a machine nobody approved gets `pending`, no
    lease and no CK), plus the RFC known-answer vectors the whole scheme rests
    on. The client half -- unwrapping CK, decrypting, unpacking -- is the native
    module's, and tests/secure_online.lua drives the real thing.
    """

    MASTER = bytes.fromhex("11" * 32)

    def setUp(self):
        super().setUp()
        import tempfile
        import threading
        import urllib.request  # noqa: F401 - used by _post below
        self.dir = tempfile.mkdtemp(prefix="lpact2-probe-")
        self.blob = b"LPS2" + bytes(range(64))
        os.makedirs(os.path.join(self.dir, "payloads"))
        with open(os.path.join(self.dir, "payloads", FP.hex() + ".bin"), "wb") as f:
            f.write(self.blob)
        with open(os.path.join(self.dir, "secret.key"), "wb") as f:
            f.write(SECRET)
        with open(os.path.join(self.dir, "sign.key"), "wb") as f:
            f.write(SIGN_SEED)
        os.environ.update(
            ACTIVATION_SECRET=os.path.join(self.dir, "secret.key"),
            ACTIVATION_STORE=os.path.join(self.dir, "store.json"),
            ACTIVATION_PAYLOADS=os.path.join(self.dir, "payloads"),
            ACTIVATION_HOST="127.0.0.1", ACTIVATION_PORT="0",
            LP_MASTER_KEY_HEX=self.MASTER.hex(), ACTIVATION_APPROVE="approve",
            ACTIVATION_SECURE="1",
            ACTIVATION_SIGN_KEY=os.path.join(self.dir, "sign.key"))
        self.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        server.Handler.config = server.Config()
        # Approve is the default now: an operator lets the machine in first.
        server.Handler.config.store.approve(HWID.hex(), known_only=False)
        self.addCleanup(self.httpd.server_close)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.shutdown)

    def _post(self, body, path="/activate"):
        import urllib.error
        import urllib.request
        port = self.httpd.server_address[1]
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path),
                                     data=body, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as reply:
                return reply.status, reply.read()
        except urllib.error.HTTPError as bad:
            return bad.code, bad.read()

    # -- the client half of the protocol, so the tests can check the bytes ---

    def _activate(self, hwid=HWID, fp=FP):
        import hashlib
        priv = os.urandom(32)
        pub = server.x25519_public(priv)
        nonce = os.urandom(16)
        body = ("LPACT2 hwid=%s fp=%s nonce=%s tag=%s now=%d epk=%s"
                % (hwid.hex(), fp.hex(), nonce.hex(), TAG.hex(),
                   int(time.time()), pub.hex())).encode()
        status, reply = self._post(body)
        if status != 200:
            return status, reply, None
        lease = bytes.fromhex(reply.decode().split()[1].split("=", 1)[1])
        fields = dict(item.split("=", 1) for item in reply.decode().split()[2:])
        shared = server.x25519(priv, lease[129:161])
        seed = server.hkdf_sha256(lease[81:97], shared,
                                  server.lp2_wrap_info(fp, lease[33:65],
                                                       pub, lease[129:161]), 64)
        want = server.hmac.new(seed[32:], server.LP2_TAG_LABEL + lease[:161]
                               + bytes.fromhex(fields["wnonce"])
                               + bytes.fromhex(fields["wck"]),
                               hashlib.sha256).digest()
        assert want == bytes.fromhex(fields["wtag"]), "wrap tag mismatch"
        stream = server.hmac.new(seed[:32], server.LP2_STREAM_LABEL
                                 + bytes.fromhex(fields["wnonce"])
                                 + server.struct.pack(">I", 0),
                                 hashlib.sha256).digest()
        ck = bytes(a ^ b for a, b in zip(bytes.fromhex(fields["wck"]), stream))
        return status, reply, {"lease": lease, "ck": ck, "nonce": nonce}

    def _fetch(self, act, tamper=False):
        import hashlib
        lease, ck = act["lease"], act["ck"]
        aid, fp, digest = lease[81:97], lease[9:17], lease[33:65]
        nonce = os.urandom(16)
        tag = server.lp2_pay_tag(ck, aid, fp, digest, nonce, int(time.time()))
        if tamper:
            tag = bytes([tag[0] ^ 1]) + tag[1:]
        body = ("LPACT2-PAY aid=%s nonce=%s tag=%s now=%d"
                % (aid.hex(), nonce.hex(), tag.hex(),
                   int(time.time()))).encode()
        status, reply = self._post(body, "/payload")
        if status != 200:
            return status, reply, None
        head, _, ciphertext = reply.partition(b"\n")
        parts = head.decode().split()
        assert parts[0] == "LPACT2PKG", head[:40]
        fields = dict(item.split("=", 1) for item in parts[1:])
        seed = server.lp2_pkg_seed(ck, aid, fp, digest)
        got = server.hmac.new(seed[32:], server.LP2_PKG_TAG_LABEL
                              + bytes.fromhex(fields["nonce"]) + ciphertext,
                              hashlib.sha256).digest()
        assert got == bytes.fromhex(fields["tag"]), "package tag mismatch"
        stream = b"".join(
            server.hmac.new(seed[:32], server.LP2_PKG_STREAM_LABEL
                            + bytes.fromhex(fields["nonce"])
                            + server.struct.pack(">I", index),
                            hashlib.sha256).digest()
            for index in range((len(ciphertext) + 31) // 32))
        package = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return status, reply, package

    # -- tests ---------------------------------------------------------------

    def test_activation_returns_a_wrapped_lease_and_no_blob(self):
        status, reply, act = self._activate()
        self.assertEqual(status, 200, reply[:80])
        self.assertTrue(reply.startswith(b"LPACT2 lease="), reply[:80])
        self.assertIsNotNone(act)
        # The build digest is in the signed lease, so the client can refuse a
        # package from another build before it unpacks anything.
        import hashlib
        self.assertEqual(act["lease"][33:65], hashlib.sha256(self.blob).digest())
        self.assertNotIn(self.blob, reply)

    def test_payload_refuses_an_activation_body(self):
        # /payload answers LPACT2-PAY only: an activation request replayed
        # there must not be answered with a package.
        body = ("LPACT2 hwid=%s fp=%s nonce=%s tag=%s now=%d epk=%s"
                % (HWID.hex(), FP.hex(), (b"\x01" * 16).hex(), TAG.hex(),
                   int(time.time()), (bytes([9]) + bytes(31)).hex())).encode()
        status, reply = self._post(body, "/payload")
        self.assertEqual(status, 403)
        self.assertIn(b"error=malformed", reply)
        self.assertNotIn(self.blob, reply)

    def test_package_fetch_returns_this_build_s_encrypted_package(self):
        import hashlib
        status, _, act = self._activate()
        self.assertEqual(status, 200)
        status, reply, package = self._fetch(act)
        self.assertEqual(status, 200, reply[:80])
        # The stored package never travels in the clear: the reply is the
        # ciphertext, and only this activation's CK opens it.
        self.assertNotIn(self.blob, reply)
        self.assertEqual(hashlib.sha256(package).digest(),
                         hashlib.sha256(self.blob).digest())
        self.assertEqual(package, self.blob)

    def test_package_fetch_with_a_wrong_tag_is_refused(self):
        status, _, act = self._activate()
        self.assertEqual(status, 200)
        status, reply, package = self._fetch(act, tamper=True)
        self.assertEqual(status, 403)
        self.assertIn(b"error=denied", reply)
        self.assertIsNone(package)

    def test_package_fetch_for_an_unknown_activation_is_refused(self):
        # A well-formed request with a fresh activation_id and a plausible tag:
        # no grant exists, so no package and no hint about which ids do.
        aid = os.urandom(16)
        body = ("LPACT2-PAY aid=%s nonce=%s tag=%s now=%d"
                % (aid.hex(), os.urandom(16).hex(), os.urandom(32).hex(),
                   int(time.time()))).encode()
        status, reply = self._post(body, "/payload")
        self.assertEqual(status, 403)
        self.assertIn(b"error=denied", reply)

    def test_replaying_an_activation_is_refused(self):
        # T5: the request key is SHA256(nonce|fp), kept until the lease ends.
        priv = os.urandom(32)
        pub = server.x25519_public(priv)
        nonce = os.urandom(16)
        body = ("LPACT2 hwid=%s fp=%s nonce=%s tag=%s now=%d epk=%s"
                % (HWID.hex(), FP.hex(), nonce.hex(), TAG.hex(),
                   int(time.time()), pub.hex())).encode()
        status, first = self._post(body)
        self.assertEqual(status, 200, first[:80])
        status, again = self._post(body)
        self.assertEqual(status, 403)
        self.assertIn(b"error=replay", again)

    def test_unknown_machine_stays_pending_without_a_lease(self):
        # T6: approve is the default; a machine nobody approved is a request,
        # not a lease, and it never reaches a CK or a package.
        stranger = bytes.fromhex("cd" * 16)
        status, reply, act = self._activate(hwid=stranger)
        self.assertEqual(status, 403)
        self.assertIn(b"error=pending", reply)
        self.assertIsNone(act)
        self.assertNotIn(self.blob, reply)

    def test_rfc7748_vector(self):
        k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd"
                          "62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c"
                          "726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(server.x25519(k, u).hex(),
                         "c3da55379de9c6908e94ea4df28d084f"
                         "32eccf03491c71f754b4075577a28552")

    def test_rfc7748_exchange_vector(self):
        a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645"
                          "df4c2f87ebc0992ab177fba51db92c2a")
        b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee6"
                          "6f3bb1292618b6fd1c2f8b27ff88e0eb")
        apub, bpub = server.x25519_public(a), server.x25519_public(b)
        self.assertEqual(apub.hex(),
                         "8520f0098930a754748b7ddcb43ef75a"
                         "0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(bpub.hex(),
                         "de9edb7d7b7dc1b4d35b61c2ece43537"
                         "3f8343c85b78674dadfc7e146f882b4f")
        self.assertEqual(server.x25519(a, bpub), server.x25519(b, apub))
        self.assertEqual(server.x25519(a, bpub).hex(),
                         "4a5d9d5ba4ce2de1728e3bf480350f25"
                         "e07e21c947d19e3376f09b3c1e161742")

    def test_x25519_refuses_a_zero_peer(self):
        # The module refuses a zero key and a zero secret; the server must not
        # wrap a CK under either, so both sides refuse the same exchange.
        self.assertIsNone(server.x25519_checked(bytes(range(1, 33)), bytes(32)))
        self.assertIsNone(server.x25519_checked(bytes(32), bytes([9]) + bytes(31)))

    def test_hkdf_rfc5869_case_1(self):
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        self.assertEqual(
            server.hkdf_sha256(salt, ikm, info, 42).hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")

    def test_hmac_rfc4231_case_1(self):
        key = b"\x0b" * 20
        self.assertEqual(
            server.hmac.new(key, b"Hi There", server.hashlib.sha256).digest().hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")


class Listening(HermeticCase):
    """Binding is where a wrong setup fails first, so it gets a real socket."""

    def setUp(self):
        super().setUp()          # SECRET/HOST/PORT/STORE and the rest: all gone
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"k" * 32)
        os.environ["ACTIVATION_SECRET"] = handle.name
        self.addCleanup(os.unlink, handle.name)

    def test_a_missing_key_is_an_error_line_not_a_traceback(self):
        os.environ["ACTIVATION_SECRET"] = "/nonexistent/secret.key"
        with self.assertRaises(SystemExit) as raised:
            server.Config()
        message = str(raised.exception.code)
        self.assertIn("cannot read ACTIVATION_SECRET", message)
        self.assertIn("/nonexistent/secret.key", message)

    def test_a_store_directory_that_does_not_exist_is_named(self):
        os.environ["ACTIVATION_STORE"] = "/nonexistent/dir/store.json"
        with self.assertRaises(SystemExit) as raised:
            server.Config()
        self.assertIn("/nonexistent/dir", str(raised.exception.code))

    def test_host_and_port_are_configurable(self):
        os.environ.update(ACTIVATION_HOST="127.0.0.1", ACTIVATION_PORT="18080")
        cfg = server.Config()
        self.assertEqual((cfg.host, cfg.port), ("127.0.0.1", 18080))

    def test_defaults_still_work(self):
        cfg = server.Config()
        self.assertEqual((cfg.host, cfg.port), ("0.0.0.0", 8080))

    def test_a_busy_port_exits_with_a_hint_not_a_traceback(self):
        import contextlib
        import io as textio
        import socket
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        self.addCleanup(busy.close)
        os.environ.update(ACTIVATION_HOST="127.0.0.1",
                          ACTIVATION_PORT=str(busy.getsockname()[1]))
        server.Handler.config = server.Config()
        err = textio.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as raised:
                server.main()
        message = str(raised.exception.code)
        self.assertIn("cannot listen on %s:%s" % (os.environ["ACTIVATION_HOST"],
                                                  os.environ["ACTIVATION_PORT"]),
                      message)
        self.assertIn("ACTIVATION_PORT", message)
        self.assertNotIn("Traceback", err.getvalue())


class AgainstTheModule(unittest.TestCase):
    """The lease this server mints must be one the real toolchain accepts.

    It signs with the module's own secret, so `activate.lua verify` -- which
    applies the module's rules, including the HMAC -- is the real judge. Skipped
    when the module or the secret is not built: everything above still runs.
    """

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.key = os.path.join(self.root, "native", "secret.key")
        if not os.path.exists(self.key):
            self.skipTest("no native/secret.key (run make native-secret)")

    def _secret(self):
        with open(self.key, "rb") as handle:
            secret = handle.read()
        if len(secret) != 32:
            self.skipTest("native/secret.key is not 32 bytes")
        return secret

    def _luajit(self):
        import shutil
        for name in ("luajit", "lua5.1", "lua"):
            found = shutil.which(name)
            if found:
                return found
        self.skipTest("no luajit on PATH")

    def _verify(self, lease, hwid=HWID, fp=FP, nonce=NONCE, tag=TAG):
        import subprocess
        return subprocess.run(
            [self._luajit(), "tools/activate.lua", "verify", "--lease", lease.hex(),
             "--secret", self.key, "--hwid", hwid.hex(), "--fp", fp.hex(),
             "--nonce", nonce.hex(), "--tag", tag.hex()],
            cwd=self.root, capture_output=True, text=True, check=False,
        )

    def test_the_toolchain_accepts_the_server_lease(self):
        lease = server.issue_lease(self._secret(), TAG, FP, HWID, NONCE,
                                   int(time.time()) + 600)
        out = self._verify(lease)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("lease ok", out.stdout)

    def test_a_lease_for_another_machine_is_refused(self):
        lease = server.issue_lease(self._secret(), TAG, FP, HWID, NONCE,
                                   int(time.time()) + 600)
        out = self._verify(lease, hwid=b"\xcd" * 16)
        self.assertNotEqual(out.returncode, 0)

    def test_a_lease_for_another_build_is_refused(self):
        lease = server.issue_lease(self._secret(), TAG, FP, HWID, NONCE,
                                   int(time.time()) + 600)
        out = self._verify(lease, fp=b"\x99" * 8)
        self.assertNotEqual(out.returncode, 0)

    def test_an_expired_lease_is_refused(self):
        lease = server.issue_lease(self._secret(), TAG, FP, HWID, NONCE,
                                   int(time.time()) - 60)
        out = self._verify(lease)
        self.assertNotEqual(out.returncode, 0)

    def test_a_flipped_byte_breaks_the_mac(self):
        lease = bytearray(server.issue_lease(self._secret(), TAG, FP, HWID, NONCE,
                                             int(time.time()) + 600))
        lease[20] ^= 0xFF          # the hwid field, inside the MAC'd body
        out = self._verify(bytes(lease), hwid=bytes(lease[20:36]))
        self.assertNotEqual(out.returncode, 0)


class LiveFlow(unittest.TestCase):
    """A real server on a real loopback port, driven over HTTP.

    The unit tests above check the pieces; this one checks that the pieces are
    wired in the order the operator relies on: ask -> pending -> approve ->
    lease, then revoke -> refused.
    """

    @classmethod
    def setUpClass(cls):
        import contextlib
        import io
        import tempfile
        import threading
        from http.server import ThreadingHTTPServer
        folder = tempfile.mkdtemp()
        secret = os.path.join(folder, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(bytes(range(32)))
        saved = dict(os.environ)
        os.environ.clear()
        os.environ.update({
            "ACTIVATION_SECRET": secret,
            "ACTIVATION_APPROVE": "approve",
            "ACTIVATION_ADMIN": "1",
            "ACTIVATION_ADMIN_TOKEN": "t" * 32,
            "ACTIVATION_STORE": os.path.join(folder, "store.json"),
        })
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                cls.config = server.Config()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        server.Handler.config = cls.config
        server.AdminHandler.config = cls.config
        cls.public = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.admin = server.LoopbackServer(("127.0.0.1", 0), server.AdminHandler)
        for srv in (cls.public, cls.admin):
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.public, cls.admin):
            srv.shutdown()
            srv.server_close()

    def call(self, method, path, body=None, port=None, headers=None):
        import http.client
        target = port or self.public.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", target, timeout=5)
        head = dict(headers or {})
        payload = body
        if isinstance(payload, str):
            payload = payload.encode()
        if payload is not None:
            head.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=head)
        reply = conn.getresponse()
        data = reply.read().decode()
        conn.close()
        return reply.status, data

    def admin_headers(self):
        return {"Authorization": "Bearer " + "t" * 32}

    def test_status_reports_the_connection_cap(self):
        # The front end sheds with a 503 once ACTIVATION_MAX_CONNECTIONS is
        # reached; the operator needs to be able to see that it happened, and
        # the status payload is the only place it can come from. The counter is
        # per-server, so a quiet server reports zero.
        port = self.admin.server_address[1]
        status, body = self.call("GET", "/admin/status",
                                 port=port, headers=self.admin_headers())
        self.assertEqual(status, 200, body)
        self.assertIn('"shed_connections": 0', body)
        self.assertIn('"max_connections": %d' % self.config.max_connections, body)

    def test_the_whole_approval_flow(self):
        hwid = bytes.fromhex("aa" * 16)
        line = request_line(hwid=hwid, nonce=bytes.fromhex("01" * 8))

        status, body = self.call("POST", "/activate", line)
        self.assertEqual(status, 403)
        self.assertIn("error=pending", body)

        port = self.admin.server_address[1]
        status, body = self.call("GET", "/admin/status",
                                 port=port, headers=self.admin_headers())
        self.assertEqual(status, 200)
        self.assertIn(hwid.hex(), body)

        status, body = self.call("POST", "/admin/approve",
                                 '{"hwid": "%s"}' % hwid.hex(),
                                 port=port, headers=self.admin_headers())
        self.assertEqual(status, 200, body)
        # A plain approve is the forever grant: expires answers null.
        self.assertIn('"expires": null', body)

        status, body = self.call("POST", "/activate",
                                 request_line(hwid=hwid,
                                              nonce=bytes.fromhex("02" * 8)))
        self.assertEqual(status, 200, body)
        self.assertIn("lease=", body)

        status, body = self.call("POST", "/admin/revoke", '{"fp": "%s"}' % FP.hex(),
                                 port=port, headers=self.admin_headers())
        self.assertEqual(status, 200, body)
        status, body = self.call("POST", "/activate",
                                 request_line(hwid=hwid,
                                              nonce=bytes.fromhex("03" * 8)))
        self.assertEqual(status, 403)
        self.assertIn("error=revoked", body)

    def test_a_timed_approval_caps_the_lease_and_then_expires(self):
        import json
        hwid = bytes.fromhex("cc" * 16)
        status, body = self.call("POST", "/activate", request_line(
            hwid=hwid, nonce=bytes.fromhex("10" * 8)))
        self.assertEqual(status, 403)
        self.assertIn("error=pending", body)

        port = self.admin.server_address[1]
        before = int(time.time())
        status, body = self.call("POST", "/admin/approve",
                                 '{"hwid": "%s", "days": 1}' % hwid.hex(),
                                 port=port, headers=self.admin_headers())
        self.assertEqual(status, 200, body)
        granted = json.loads(body)
        self.assertEqual(granted["days"], 1)
        # The reply names the end, so the operator can read it back.
        self.assertAlmostEqual(granted["expires"], before + 86400, delta=10)

        # The lease dies with the subscription, not with ACTIVATION_DAYS.
        # The class config's lease length is the 1-day default -- the same
        # as the subscription -- which could not tell a cap from a
        # coincidence, so raise it: only the subscription cap can then
        # explain a lease that ends within the day.
        self.config.days = 30.0
        self.addCleanup(setattr, self.config, "days", 1.0)
        status, body = self.call("POST", "/activate", request_line(
            hwid=hwid, nonce=bytes.fromhex("11" * 8)))
        self.assertEqual(status, 200, body)
        lease_hex = body.split("lease=")[1].strip()
        lease_expires = int.from_bytes(bytes.fromhex(lease_hex)[4:8], "little")
        self.assertAlmostEqual(lease_expires, granted["expires"], delta=10)

        # Run the subscription out (in the store; the wall clock is not
        # ours to move) and the next start is `expired`, not `pending`.
        self.config.store.approvals[hwid.hex()] = int(time.time()) - 1
        status, body = self.call("POST", "/activate", request_line(
            hwid=hwid, nonce=bytes.fromhex("12" * 8)))
        self.assertEqual(status, 403)
        self.assertIn("error=expired", body)
        self.assertNotIn("lease=", body)

        # A junk subscription length is a 400 that changes nothing.
        for bad_days in ("0", "-3", '"soon"', "true"):
            status, body = self.call(
                "POST", "/admin/approve",
                '{"hwid": "%s", "days": %s}' % (hwid.hex(), bad_days),
                port=port, headers=self.admin_headers())
            self.assertEqual(status, 400, (bad_days, body))
            self.assertIn("error", body)

    def test_a_honeypot_tag_is_logged_and_refused_like_a_denial(self):
        import json
        canary = bytes.fromhex("cafebabedeadbeef")
        self.config.honeypots.add(canary.hex())
        hwid = bytes.fromhex("bb" * 16)
        fp = bytes.fromhex("99" * 8)
        line = request_line(hwid=hwid, fp=fp,
                            nonce=bytes.fromhex("04" * 8), tag=canary)
        status, body = self.call("POST", "/activate", line)
        self.assertEqual(status, 403)
        # Refused exactly like a denied machine: the reply never says the
        # tag was planted, and no lease comes out of it.
        self.assertIn("error=denied", body)
        self.assertNotIn("lease=", body)

        port = self.admin.server_address[1]
        status, body = self.call("GET", "/admin/status", port=port,
                                 headers=self.admin_headers())
        self.assertEqual(status, 200, body)
        hit = json.loads(body)["honeypots"][canary.hex()]
        self.assertEqual(hit["count"], 1)
        self.assertEqual(hit["hwid"], hwid.hex())
        self.assertEqual(hit["fp"], fp.hex())

        # The presenter never entered the customer queue.
        status, body = self.call("GET", "/admin/requests", port=port,
                                 headers=self.admin_headers())
        self.assertEqual(status, 200)
        self.assertNotIn(hwid.hex(), body)

    def test_the_admin_port_wants_the_token(self):
        port = self.admin.server_address[1]
        status, body = self.call("GET", "/admin/status", port=port)
        self.assertEqual(status, 401)
        status, body = self.call("GET", "/admin/status", port=port,
                                 headers={"Authorization": "Bearer nope"})
        self.assertEqual(status, 401)

    def test_a_forwarded_host_header_is_refused_over_the_wire(self):
        port = self.admin.server_address[1]
        status, body = self.call("GET", "/admin/status", port=port,
                                 headers={"Host": "lic.example.com",
                                          "Authorization": "Bearer " + "t" * 32})
        self.assertEqual(status, 403)
        self.assertIn("loopback host", body)

    def test_the_public_port_has_no_admin_routes(self):
        status, body = self.call("GET", "/admin/status")
        self.assertEqual(status, 404)



class AdminPdbEndpoint(unittest.TestCase):
    """The PDB store on the admin socket (docs/pdb.md section 6, server half).

    Its own server and its own data directory, so a PDB left by one test
    cannot make another one pass, and the class that owns the config is this
    one (AdminHandler.config is a class attribute).
    """

    @classmethod
    def setUpClass(cls):
        import threading
        cls.folder = tempfile.mkdtemp()
        secret = os.path.join(cls.folder, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(SECRET)
        saved = dict(os.environ)
        os.environ.clear()
        os.environ.update({
            "ACTIVATION_SECRET": secret,
            "ACTIVATION_ADMIN": "1",
            "ACTIVATION_ADMIN_TOKEN": "t" * 32,
            "ACTIVATION_STORE": os.path.join(cls.folder, "store.json"),
        })
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                cls.config = server.Config()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        server.AdminHandler.config = cls.config
        cls.admin = server.LoopbackServer(("127.0.0.1", 0), server.AdminHandler)
        threading.Thread(target=cls.admin.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.admin.shutdown()
        cls.admin.server_close()
        shutil.rmtree(cls.folder, True)

    def setUp(self):
        self.port = self.admin.server_address[1]
        for name in os.listdir(self.pdb_dir()) if os.path.isdir(self.pdb_dir()) else []:
            os.unlink(os.path.join(self.pdb_dir(), name))

    def pdb_dir(self):
        return os.path.join(self.folder, "pdb")

    def pdb_file(self, fp):
        return os.path.join(self.pdb_dir(), fp + ".json")

    def files_for(self, fp):
        folder = self.pdb_dir()
        if not os.path.isdir(folder):
            return []
        return sorted(name for name in os.listdir(folder)
                      if name.startswith(fp))

    def pdb_doc(self, fp, **changes):
        doc = {"version": 1, "fp": fp, "protos": {}}
        doc.update(changes)
        return json.dumps(doc).encode("utf-8")

    def call(self, method, path, body=None, token="t" * 32, headers=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        head = dict(headers or {})
        if token is not None:
            head["Authorization"] = "Bearer " + token
        payload = body
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        if payload is not None:
            head.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=head)
        reply = conn.getresponse()
        blob = reply.read()
        conn.close()
        return reply.status, blob

    def test_an_upload_comes_back_byte_for_byte(self):
        fp = "0123456789ab"
        doc = self.pdb_doc(fp, entry="src/app.lua",
                           protos={"12": {"name": "load_config", "stage": 1}})
        status, body = self.call("POST", "/admin/pdb/" + fp, doc)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["fp"], fp)
        self.assertTrue(json.loads(body)["created"])
        status, got = self.call("GET", "/admin/pdb/" + fp)
        self.assertEqual(status, 200)
        self.assertEqual(got, doc)

    def test_the_stored_file_is_0600(self):
        import stat
        fp = "aa00bb11cc22"
        self.call("POST", "/admin/pdb/" + fp, self.pdb_doc(fp))
        mode = stat.S_IMODE(os.stat(self.pdb_file(fp)).st_mode)
        self.assertEqual(oct(mode), oct(0o600), "stored pdb mode is %o" % mode)

    def test_a_missing_or_wrong_token_is_refused_like_admin_status(self):
        fp = "0123456789ac"
        body = self.pdb_doc(fp)
        # Same guard, so the same answers: compare against the endpoint that
        # already exists rather than against a copy of its behaviour here.
        for token, label in ((None, "no token"), ("y" * 32, "wrong token")):
            with self.subTest(label):
                status, blob = self.call("POST", "/admin/pdb/" + fp, body,
                                         token=token)
                ref_status, ref_blob = self.call("POST", "/admin/revoke",
                                                 b'{"fp": "x"}', token=token)
                self.assertEqual((status, blob), (ref_status, ref_blob))
                self.assertEqual(status, 401, blob)
                status, blob = self.call("GET", "/admin/pdb/" + fp, token=token)
                ref_status, ref_blob = self.call("GET", "/admin/status",
                                                 token=token)
                self.assertEqual((status, blob), (ref_status, ref_blob))
                self.assertEqual(status, 401, blob)
        self.assertEqual(self.files_for(fp), [], "a refused upload wrote a file")

    def test_traversal_and_malformed_fingerprints_are_refused(self):
        bad = ("../store", "..", "0123456789ABCD", "0123456789a", "0123456789abc",
               "0123456789a%2e", "0123456789ag", "")
        for fp in bad:
            with self.subTest(fp=fp):
                status, blob = self.call("GET", "/admin/pdb/" + fp)
                self.assertEqual(status, 400, blob)
                status, blob = self.call("POST", "/admin/pdb/" + fp,
                                         self.pdb_doc("0123456789ab"))
                self.assertEqual(status, 400, blob)
        self.assertEqual(self.files_for(""), [], "a refused name wrote a file")
        self.assertFalse(os.path.exists(os.path.join(self.folder, "store")),
                         "a traversal escaped the pdb directory")

    def test_an_oversize_upload_is_refused_without_reading_it(self):
        fp = "0123456789ad"
        # The declared length alone is over the cap: the handler refuses it
        # before reading, so no 16 MiB body is ever buffered (in the test or
        # in the server).
        status, blob = self.call(
            "POST", "/admin/pdb/" + fp, None,
            headers={"Content-Length": str(server.PDB_MAX_BYTES + 1)})
        self.assertEqual(status, 413, blob)
        self.assertEqual(self.files_for(fp), [], "an oversize upload wrote a file")

    def test_a_body_that_is_not_a_pdb_is_refused_and_nothing_is_left(self):
        fp = "0123456789ae"
        cases = {
            "not json": b"{not json",
            "not an object": b'["version", 1]',
            "no version": json.dumps({"fp": fp}).encode(),
            "wrong version": self.pdb_doc(fp, version=2),
            "version as a bool": self.pdb_doc(fp, version=True),
            "fp mismatch": json.dumps({"version": 1,
                                       "fp": "ba9876543210"}).encode(),
            "no fp": json.dumps({"version": 1}).encode(),
        }
        for label, body in cases.items():
            with self.subTest(label):
                status, blob = self.call("POST", "/admin/pdb/" + fp, body)
                self.assertEqual(status, 400, blob)
                self.assertEqual(self.files_for(fp), [],
                                 "%s left a file behind" % label)
        status, blob = self.call("POST", "/admin/pdb/" + fp, b"")
        self.assertEqual(status, 400, blob)

    def test_a_get_for_an_unknown_build_is_404(self):
        status, blob = self.call("GET", "/admin/pdb/001122334455")
        self.assertEqual(status, 404, blob)
        self.assertIn("error", json.loads(blob))

    def test_an_overwrite_replaces_the_content(self):
        fp = "0123456789af"
        first = self.pdb_doc(fp, note="first")
        second = self.pdb_doc(fp, note="second")
        self.assertEqual(self.call("POST", "/admin/pdb/" + fp, first)[0], 200)
        status, blob = self.call("POST", "/admin/pdb/" + fp, second)
        self.assertEqual(status, 200, blob)
        self.assertFalse(json.loads(blob)["created"])
        status, got = self.call("GET", "/admin/pdb/" + fp)
        self.assertEqual((status, got), (200, second))
        self.assertEqual(self.files_for(fp), [fp + ".json"],
                         "the overwrite left a temporary file behind")

    def test_there_is_no_listing_endpoint(self):
        fp = "0123456789b0"
        self.call("POST", "/admin/pdb/" + fp, self.pdb_doc(fp))
        for path in ("/admin/pdb", "/admin/pdbs"):
            with self.subTest(path):
                status, blob = self.call("GET", path)
                self.assertEqual(status, 404, blob)
        # The directory itself is not a build name: the route answers 400 and
        # never a listing.
        status, blob = self.call("GET", "/admin/pdb/")
        self.assertEqual(status, 400, blob)
        self.assertNotIn(fp, blob.decode())

    def test_a_config_without_a_store_has_no_pdb_directory(self):
        handler = type("Fake", (), {})()
        handler.config = type("Config", (), {})()
        handler.config.store = server.Store(None, 600)
        self.assertIsNone(server.AdminHandler._pdb_dir(handler))


class PayloadEndpoint(unittest.TestCase):
    """Launcher mode (--online-payload): POST /payload hands the packed blob
    to a machine the lease checks let through, and to nobody else."""

    BLOB = b"LPP1" + bytes(range(256)) * 4

    @classmethod
    def setUpClass(cls):
        import contextlib
        import io
        import tempfile
        import threading
        from http.server import ThreadingHTTPServer
        folder = tempfile.mkdtemp()
        cls.folder = folder
        secret = os.path.join(folder, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(bytes(range(32)))
        payloads = os.path.join(folder, "payloads")
        os.mkdir(payloads)
        with open(os.path.join(payloads, FP.hex() + ".bin"), "wb") as handle:
            handle.write(cls.BLOB)
        saved = dict(os.environ)
        os.environ.clear()
        os.environ.update({
            "ACTIVATION_SECRET": secret,
            "ACTIVATION_PAYLOADS": payloads,
            "ACTIVATION_STORE": os.path.join(folder, "store.json"),
            # These tests are about the payload path, not the approval queue,
            # so they opt into open mode explicitly (the default is approve).
            "ACTIVATION_APPROVE": "open",
        })
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                cls.config = server.Config()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        server.Handler.config = cls.config
        cls.public = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=cls.public.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.public.shutdown()
        cls.public.server_close()

    def call_bytes(self, path, body):
        import http.client
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.public.server_address[1], timeout=5)
        conn.request("POST", path, body=body)
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        return reply.status, data

    def test_payload_follows_the_lease_line(self):
        status, body = self.call_bytes("/payload", request_line(
            nonce=bytes.fromhex("0a" * 8)))
        self.assertEqual(status, 200)
        line, blob = body.split(b"\n", 1)
        self.assertTrue(line.startswith(b"LPACT1 lease="), line[:40])
        self.assertEqual(blob, self.BLOB)

    def test_unknown_build_gets_unavailable_not_a_lease(self):
        other_fp = bytes.fromhex("99" * 8)
        status, body = self.call_bytes("/payload", request_line(
            fp=other_fp, nonce=bytes.fromhex("0b" * 8)))
        self.assertEqual(status, 403)
        self.assertIn(b"error=unavailable", body)
        self.assertNotIn(b"lease=", body)
        self.assertNotIn(self.BLOB, body)

    def test_activate_still_answers_with_the_lease_only(self):
        status, body = self.call_bytes("/activate", request_line(
            nonce=bytes.fromhex("0c" * 8)))
        self.assertEqual(status, 200)
        self.assertNotIn(self.BLOB, body)
        self.assertEqual(body.count(b"\n"), 1)


class PayloadApproveGate(unittest.TestCase):
    """In approve mode a waiting machine gets pending, never the blob."""

    @classmethod
    def setUpClass(cls):
        import contextlib
        import io
        import tempfile
        import threading
        from http.server import ThreadingHTTPServer
        folder = tempfile.mkdtemp()
        secret = os.path.join(folder, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(bytes(range(32)))
        payloads = os.path.join(folder, "payloads")
        os.mkdir(payloads)
        with open(os.path.join(payloads, FP.hex() + ".bin"), "wb") as handle:
            handle.write(PayloadEndpoint.BLOB)
        saved = dict(os.environ)
        os.environ.clear()
        os.environ.update({
            "ACTIVATION_SECRET": secret,
            "ACTIVATION_PAYLOADS": payloads,
            "ACTIVATION_APPROVE": "approve",
            "ACTIVATION_STORE": os.path.join(folder, "store.json"),
        })
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                cls.config = server.Config()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        server.Handler.config = cls.config
        cls.public = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=cls.public.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.public.shutdown()
        cls.public.server_close()

    def test_pending_machine_never_sees_the_blob(self):
        import http.client
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.public.server_address[1], timeout=5)
        conn.request("POST", "/payload", body=request_line(
            hwid=bytes.fromhex("bb" * 16), nonce=bytes.fromhex("0d" * 8)))
        reply = conn.getresponse()
        body = reply.read()
        conn.close()
        self.assertEqual(reply.status, 403)
        self.assertIn(b"error=pending", body)
        self.assertNotIn(PayloadEndpoint.BLOB, body)




class HttpBounds(HermeticCase):
    """A connection that never finishes its header must not hold a thread for
    ever, and live connections are capped.

    Both are the same denial of service seen from two ends: every connection
    costs a thread, and the rate limiter counts *requests*, so a client that
    opens sockets and sends nothing is invisible to it. `Handler.timeout` ends
    the wait; `BoundedThreadingHTTPServer` sheds past the cap with a 503, which
    costs no thread at all.
    """

    def setUp(self):
        super().setUp()
        import tempfile
        import threading
        self.dir = tempfile.mkdtemp(prefix="lp-bounds-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        secret = os.path.join(self.dir, "secret.key")
        with open(secret, "wb") as handle:
            handle.write(SECRET)
        os.chmod(secret, 0o600)
        os.environ.update(ACTIVATION_SECRET=secret,
                          ACTIVATION_STORE=os.path.join(self.dir, "store.json"),
                          ACTIVATION_HOST="127.0.0.1", ACTIVATION_PORT="0",
                          ACTIVATION_MAX_CONNECTIONS="2")
        server.Handler.config = server.Config()
        self.saved_timeout = server.Handler.timeout
        self.addCleanup(setattr, server.Handler, "timeout", self.saved_timeout)
        self.httpd = server.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), server.Handler, max_connections=2)
        self.addCleanup(self.httpd.server_close)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.shutdown)

    def _health(self):
        import urllib.request
        port = self.httpd.server_address[1]
        with urllib.request.urlopen("http://127.0.0.1:%d/health" % port,
                                    timeout=5) as reply:
            return reply.status, reply.read()

    def _idle(self):
        """A socket the server has accepted and is waiting on: no blank line."""
        import socket
        port = self.httpd.server_address[1]
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(b"POST /activate HTTP/1.1\r\nHost: slow\r\n")
        return sock

    def test_a_partial_header_is_dropped_at_the_socket_timeout(self):
        import socket
        server.Handler.timeout = 0.4          # the test's clock, not the product's
        slow = self._idle()
        slow.settimeout(5)
        started = time.monotonic()
        self.assertEqual(slow.recv(1), b"", "the server did not close the slow client")
        waited = time.monotonic() - started
        self.assertGreaterEqual(waited, 0.3, "closed before the timeout: %.2fs" % waited)
        self.assertLess(waited, 4.0, "closed late: %.2fs" % waited)
        # The slot the slow client held is back, and a real request is served.
        self.assertEqual(self._health()[0], 200)

    def test_connections_past_the_cap_are_shed_and_traffic_resumes(self):
        import socket
        server.Handler.timeout = 3.0          # keep the slots held long enough
        first, second = self._idle(), self._idle()
        time.sleep(0.2)                       # let the accept loop dispatch both
        self.assertEqual(self.httpd.shed, 0)
        extra = socket.create_connection(
            ("127.0.0.1", self.httpd.server_address[1]), timeout=5)
        self.addCleanup(extra.close)
        extra.settimeout(5)
        reply = extra.recv(4096)
        self.assertIn(b"503", reply, "a connection past the cap was served: %r" % reply)
        self.assertEqual(self.httpd.shed, 1)
        # Legitimate traffic is unaffected once the rooms are free again.
        first.close()
        second.close()
        deadline = time.monotonic() + 10
        while True:
            try:
                self.assertEqual(self._health()[0], 200)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)


if __name__ == "__main__":
    unittest.main(verbosity=2)
