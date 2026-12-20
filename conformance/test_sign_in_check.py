"""sign_in_check.py against a small in-test app that follows the latchwise rules, then against the
same app with one fault planted at a time: each fault must fail the check that names its rule, and nothing else may
pass that should not. Binds 127.0.0.1 only."""

from __future__ import annotations

import http.server
import json
import secrets
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign_in_check as sic  # noqa: E402

PASSWORD = "correct-horse-battery-1"
DOOR_KEY = secrets.token_urlsafe(32)
FORWARDING = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip")
HEADERS = (("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
           ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"))


def make_server(faults: frozenset[str]) -> http.server.ThreadingHTTPServer:
    sessions: set[str] = set()
    wrong: list[tuple[float, str]] = []
    guard = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _send(self, status, payload, cookie=None):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for name, value in HEADERS:
                if name == "Content-Security-Policy" and "no_csp" in faults:
                    continue
                if name == "Content-Security-Policy" and "inline_script_after_default" in faults:
                    value = "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
                self.send_header(name, value)
            if cookie is not None:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)

        def _own(self):
            host_ok = self.headers.get("Host", "") in (f"127.0.0.1:{self.server.server_port}",
                                                       f"localhost:{self.server.server_port}")
            looked_at = ("x-forwarded-for",) if "xff_only" in faults else FORWARDING
            forwarded = any(h in self.headers for h in looked_at) and "trust_forwarded" not in faults
            if "trust_identity_header" in faults and self.headers.get("Remote-User"):
                return True
            return host_ok and not forwarded

        def _session(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "s" and value in sessions:
                    return value
            return None

        def _door(self):
            if self.headers.get("X-Auth-Request-Email") is None:
                return False
            if "door_by_address_only" in faults:
                return True
            return secrets.compare_digest(self.headers.get("X-Front-Door-Key", ""), DOOR_KEY)

        def do_GET(self):
            if self._own() or self._session() or self._door():
                self._send(200, {"ok": True})
            else:
                self._send(401, {"error": "sign in first"})

        def do_POST(self):
            if "blanket_401" in faults and not self._session():
                return self._send(401, {"error": "sign in first"})
            if "Content-Length" not in self.headers:
                self.close_connection = True
                return self._send(411, {"error": "length required"})
            length = int(self.headers.get("Content-Length", "0"))
            if length > 4096:
                self.close_connection = True
                return self._send(413, {"error": "too large"})
            data = self.rfile.read(length)
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(415, {"error": "json only"})
            origin = self.headers.get("Origin")
            scheme = "https" if self.headers.get("X-Forwarded-Proto") == "https" else "http"
            foreign = origin is not None and origin != f"{scheme}://127.0.0.1:{self.server.server_port}"
            cross = self.headers.get("Sec-Fetch-Site") not in (None, "same-origin")
            if (foreign or cross) and "accept_foreign_origin" not in faults:
                return self._send(403, {"error": "cross-site"})
            given = json.loads(data or b"{}")
            if self.path == "/api/signout":
                if "signout_keeps_session" not in faults:
                    sessions.discard(self._session() or "")
                return self._send(200, {"signed_in": False}, cookie="s=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
            if self.path == "/api/signin":
                if not isinstance(given.get("password"), str):
                    return self._send(400, {"error": "send the password"})
                ip = self.headers.get("X-Forwarded-For") if "rate_limit_per_xff" in faults else ""
                with guard:
                    now = time.time()
                    recent = [t for t, who in wrong if t > now - 60 and who == ip]
                    if len(recent) >= 5 and "no_rate_limit" not in faults:
                        return self._send(429, {"error": "wait"})
                    if given["password"] != PASSWORD and "racy_limit" not in faults:
                        wrong.append((now, ip))  # counted under the lock, before answering
                        return self._send(401, {"error": "wrong password"})
                if given["password"] != PASSWORD:  # racy_limit: the slow check outside the lock
                    time.sleep(0.2)
                    wrong.append((now, ip))
                    return self._send(401, {"error": "wrong password"})
                token = secrets.token_hex(32)
                sessions.add(token)
                flags = "Path=/; SameSite=Strict; Max-Age=604800"
                if "no_httponly" not in faults:
                    flags += "; HttpOnly"
                if self.headers.get("X-Forwarded-Proto") == "https":
                    flags += "; Secure"
                return self._send(200, {"signed_in": True}, cookie=f"s={token}; {flags}")
            return self._send(404, {"error": "no such path"})

    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def check(faults: frozenset[str] = frozenset()) -> sic.Report:
    server = make_server(faults)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        app = sic.App(f"http://127.0.0.1:{server.server_port}")
        return sic.run(app, "/api/state", PASSWORD, body_cap=4096, door_key=DOOR_KEY)
    finally:
        server.shutdown()
        server.server_close()


class SignInCheckTest(unittest.TestCase):
    def test_contract_app_passes_every_check(self):
        report = check()
        self.assertEqual([], [(r.rule, r.name, r.detail) for r in report.failed], report.text())
        self.assertFalse([r for r in report.results if r.outcome == "skip"])

    def test_each_planted_fault_fails_its_rule(self):
        planted = {
            "trust_forwarded": "SI-1",
            "trust_identity_header": "SI-14",
            "no_csp": "SI-13",
            "accept_foreign_origin": "SI-12",
            "no_httponly": "SI-9",
            "signout_keeps_session": "SI-10",
            "no_rate_limit": "SI-7",
            "xff_only": "SI-1",
            "inline_script_after_default": "SI-13",
            "blanket_401": "SI-12",
            "door_by_address_only": "SI-14",
            "rate_limit_per_xff": "SI-7",
        }
        for fault, rule in planted.items():
            with self.subTest(fault=fault):
                failed_rules = {r.rule for r in check(frozenset({fault})).failed}
                self.assertIn(rule, failed_rules, f"{fault} should fail {rule}")

    def test_without_password_session_checks_are_skipped_not_passed(self):
        server = make_server(frozenset())
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            report = sic.run(sic.App(f"http://127.0.0.1:{server.server_port}"), "/api/state", None, body_cap=4096)
        finally:
            server.shutdown()
            server.server_close()
        skipped = {r.rule for r in report.results if r.outcome == "skip"}
        self.assertEqual({"SI-7", "SI-8", "SI-9", "SI-10", "SI-14", "SI-17"}, skipped)

    def test_parallel_guesses(self):
        for faults, ok in ((frozenset(), True), (frozenset({"racy_limit"}), False)):
            server = make_server(faults)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                report = sic.check_parallel_guesses(sic.App(f"http://127.0.0.1:{server.server_port}"))
            finally:
                server.shutdown()
                server.server_close()
            self.assertEqual(ok, not report.failed, (faults, report.text()))

    def test_token_bits(self):
        self.assertEqual(172, sic.token_bits("a" * 43))
        self.assertEqual(258, sic.token_bits("z" * 43))
        self.assertEqual(256, sic.token_bits("ab" * 32))

    def test_cookie_parts(self):
        name, value, attrs = sic.cookie_parts("s=abc; Path=/; HttpOnly; SameSite=Strict; Max-Age=10")
        self.assertEqual(("s", "abc"), (name, value))
        self.assertEqual({"path": "/", "httponly": "", "samesite": "Strict", "max-age": "10"}, attrs)

    def test_bad_base_is_a_usage_error(self):
        self.assertEqual(2, sic.main(["--base", "ftp://x", "--protected", "/api/x"]))


if __name__ == "__main__":
    unittest.main()
