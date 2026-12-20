"""app_gate's own tests, then the example app driven by the conformance check (conformance/sign_in_check.py).
Binds 127.0.0.1 only."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path

import _paths  # noqa: F401
import app_gate  # noqa: E402
import example_server  # noqa: E402

PASSWORD = "correct-horse-battery-staple"  # leak-gate: allow test fixture, not a credential


class PasswordTest(unittest.TestCase):
    def test_floor_is_fifteen(self):
        self.assertIsNotNone(app_gate.password_problem("x" * 14))
        self.assertIsNone(app_gate.password_problem("x" * 15))
        self.assertIsNone(app_gate.password_problem("é" * 64))

    def test_hash_is_argon2id_at_owasp_minimum(self):
        stored = app_gate.hash_password(PASSWORD)
        self.assertTrue(stored.startswith("$argon2id$v=19$m=19456,t=2,p=1$"))
        self.assertTrue(app_gate.check_password(stored, PASSWORD))
        self.assertFalse(app_gate.check_password(stored, PASSWORD + "x"))

    def test_hash_asking_for_too_much_memory_matches_nothing(self):
        self.assertFalse(app_gate.check_password("$argon2id$v=19$m=999999999,t=2,p=1$YWJj$YWJj", PASSWORD))

    def test_hash_below_the_floor_matches_nothing(self):
        from argon2 import PasswordHasher, Type
        weak = PasswordHasher(type=Type.ID, time_cost=1, memory_cost=8, parallelism=1).hash(PASSWORD)
        self.assertFalse(app_gate.check_password(weak, PASSWORD))

    def test_password_set_before_normalizing_still_matches(self):
        from argon2 import PasswordHasher, Type
        raw = "\uff21" * 16  # full-width A: NFKC turns it into "A"
        old = PasswordHasher(type=Type.ID, **app_gate.ARGON2).hash(raw)
        self.assertTrue(app_gate.check_password(old, raw))

    def test_https_app_takes_its_own_https_origin(self):
        h = {"Host": "h:1", "Content-Length": "2", "Content-Type": "application/json", "Origin": "https://h:1"}
        self.assertEqual({}, app_gate.admit_post(h, lambda n: b"{}", tls=True))

    def test_same_password_in_another_unicode_form_matches(self):
        stored = app_gate.hash_password("caf\u00e9-" + "x" * 15)
        self.assertTrue(app_gate.check_password(stored, "cafe\u0301-" + "x" * 15))

    def test_file_is_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sub" / "page-password"
            app_gate.write_password(path, PASSWORD)
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)
            with self.assertRaises(ValueError):
                app_gate.write_password(path, "short")


class GateTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "page-password"
        self.now = [1000.0]
        self.gate = app_gate.Gate(self.path, "s", clock=lambda: self.now[0])

    def tearDown(self):
        self.dir.cleanup()

    def test_new_password_ends_every_session(self):
        app_gate.write_password(self.path, PASSWORD)
        session = self.gate.sign_in(PASSWORD)
        self.assertTrue(self.gate.signed_in(f"s={session}"))
        app_gate.write_password(self.path, PASSWORD + "-new")
        self.assertFalse(self.gate.signed_in(f"s={session}"))

    def test_session_expires(self):
        app_gate.write_password(self.path, PASSWORD)
        session = self.gate.sign_in(PASSWORD)
        self.now[0] += app_gate.SESSION_SECONDS + 1
        self.assertFalse(self.gate.signed_in(f"s={session}"))

    def test_setup_code_works_once(self):
        code = self.gate.open_setup()
        self.gate.set_up(code, PASSWORD)
        with self.assertRaises(app_gate.Refused) as no:
            self.gate.set_up(code, PASSWORD)
        self.assertEqual(409, no.exception.status)

    def test_guess_limit_then_lockout(self):
        app_gate.write_password(self.path, PASSWORD)
        for _ in range(app_gate.TRIES_PER_MINUTE):
            with self.assertRaises(app_gate.Refused):
                self.gate.sign_in("wrong-wrong-wrong")
        with self.assertRaises(app_gate.Refused) as no:
            self.gate.sign_in(PASSWORD)
        self.assertEqual(429, no.exception.status)

    def test_parallel_guesses_stay_under_the_limit(self):
        app_gate.write_password(self.path, PASSWORD)
        statuses: list[int] = []
        lock = threading.Lock()

        def guess():
            try:
                self.gate.sign_in("wrong-wrong-wrong")
            except app_gate.Refused as no:
                with lock:
                    statuses.append(no.status)
        threads = [threading.Thread(target=guess) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(app_gate.TRIES_PER_MINUTE, statuses.count(401), statuses)
        self.assertEqual(12 - app_gate.TRIES_PER_MINUTE, statuses.count(429), statuses)

    def test_right_password_does_not_use_up_a_try(self):
        app_gate.write_password(self.path, PASSWORD)
        for _ in range(app_gate.TRIES_PER_MINUTE + 2):
            self.gate.sign_in(PASSWORD)
        self.now[0] += 61
        self.assertTrue(self.gate.sign_in(PASSWORD))


class RequestTest(unittest.TestCase):
    def test_owner_needs_loopback_host_and_no_forwarding(self):
        self.assertTrue(app_gate.is_own("me", {"Host": "127.0.0.1:80"}, 80))
        self.assertFalse(app_gate.is_own("me", {"Host": "127.0.0.1:80", "X-Forwarded-For": "1.2.3.4"}, 80))
        self.assertFalse(app_gate.is_own("me", {"Host": "evil.example:80"}, 80))
        self.assertFalse(app_gate.is_own("here", {"Host": "127.0.0.1:80"}, 80))

    def test_proxy_identity_needs_the_address_and_the_door_key(self):
        key = "k" * 43
        h = {"X-Auth-Request-Email": "a@example.com", "X-Front-Door-Key": key}
        self.assertEqual("a@example.com", app_gate.proxy_identity(("127.0.0.1", 5), h, "127.0.0.1", key))
        self.assertIsNone(app_gate.proxy_identity(("127.0.0.2", 5), h, "127.0.0.1", key))
        self.assertIsNone(app_gate.proxy_identity(("127.0.0.1", 5), h, None, key))
        # Any local process connects from 127.0.0.1: the address alone must never be enough (SI-14).
        self.assertIsNone(app_gate.proxy_identity(("127.0.0.1", 5), h, "127.0.0.1", None))
        no_key = {"X-Auth-Request-Email": "a@example.com"}
        self.assertIsNone(app_gate.proxy_identity(("127.0.0.1", 5), no_key, "127.0.0.1", key))
        wrong = {"X-Auth-Request-Email": "a@example.com", "X-Front-Door-Key": "x" * 43}
        self.assertIsNone(app_gate.proxy_identity(("127.0.0.1", 5), wrong, "127.0.0.1", key))
        # Only the closed set of identity headers counts.
        self.assertIsNone(app_gate.proxy_identity(("127.0.0.1", 5), {**h, "X-Forwarded-Email": "b@example.com"},
                                                  "127.0.0.1", key, header="X-Forwarded-Email"))

    def test_door_key_file_must_be_private_and_long(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "door.key"
            path.write_text("k" * 43)
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError):
                app_gate.read_door_key(path)
            os.chmod(path, 0o600)
            self.assertEqual("k" * 43, app_gate.read_door_key(path))
            path.write_text("short")
            with self.assertRaises(ValueError):
                app_gate.read_door_key(path)

    def test_admit_post_refusals(self):
        def admit(headers, body=b"{}"):
            try:
                app_gate.admit_post({"Host": "h:1", "Content-Length": str(len(body)), **headers}, lambda n: body)
                return 200
            except app_gate.Refused as no:
                return no.status
        self.assertEqual(200, admit({"Content-Type": "application/json", "Origin": "http://h:1"}))
        https = {"Content-Type": "application/json", "X-Forwarded-Proto": "https"}
        self.assertEqual(200, admit({**https, "Origin": "https://h:1"}))
        self.assertEqual(403, admit({**https, "Origin": "http://h:1"}))
        self.assertEqual(403, admit({"Content-Type": "application/json", "Sec-Fetch-Site": "none"}))
        self.assertEqual(413, admit({"Content-Type": "application/json", "Content-Length": str(3 * 1024 * 1024)}))
        self.assertEqual(415, admit({"Content-Type": "text/plain"}))
        self.assertEqual(403, admit({"Content-Type": "application/json", "Origin": "https://evil.example"}))
        self.assertEqual(403, admit({"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}))
        self.assertEqual(413, admit({"Content-Type": "application/json", "Content-Length": "99999999"}))

    def test_csp_must_forbid_framing(self):
        with self.assertRaises(ValueError):
            app_gate.security_headers("default-src 'self'")

    def test_csp_must_forbid_inline_script(self):
        for csp in ("default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"):
            with self.assertRaises(ValueError):
                app_gate.security_headers(csp)
        app_gate.security_headers("default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")


class ContractTest(unittest.TestCase):
    """The example app against the conformance check: every rule it can see must pass."""

    def test_example_app_meets_the_rules(self):
        import sign_in_check as sic
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "page-password"
            app_gate.write_password(path, PASSWORD)
            server = example_server.AppServer("127.0.0.1", 0, path)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                report = sic.run(sic.App(f"http://127.0.0.1:{server.server_port}"), "/api/state", PASSWORD,
                                 body_cap=app_gate.BODY_LIMIT)
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual([], [(r.rule, r.name, r.detail) for r in report.failed], report.text())
        with tempfile.TemporaryDirectory() as d:  # a fresh instance: parallel wrong guesses stay under SI-7
            path = Path(d) / "page-password"
            app_gate.write_password(path, PASSWORD)
            server = example_server.AppServer("127.0.0.1", 0, path)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                report = sic.check_parallel_guesses(sic.App(f"http://127.0.0.1:{server.server_port}"))
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual([], [(r.rule, r.name, r.detail) for r in report.failed], report.text())
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "page-password"
            app_gate.write_password(path, PASSWORD)
            key_file = Path(d) / "door.key"
            key_file.write_text("k" * 43)
            key_file.chmod(0o600)
            server = example_server.AppServer("127.0.0.1", 0, path, "127.0.0.1", key_file)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                # Behind the door the app keeps no cookie session (SI-14a), so the password checks do not apply.
                report = sic.run(sic.App(f"http://127.0.0.1:{server.server_port}"), "/api/state", None,
                                 body_cap=app_gate.BODY_LIMIT, door_key="k" * 43)
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual([], [(r.rule, r.name, r.detail) for r in report.failed], report.text())
        self.assertIn("SI-14", {r.rule for r in report.results if r.outcome == "pass"})


if __name__ == "__main__":
    unittest.main()
