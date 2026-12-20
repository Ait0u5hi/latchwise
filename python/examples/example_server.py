"""The smallest app that uses app_gate: one protected API path, the three sign-in posts, and the plain sign-in page an
app may use until it draws its own. The tests drive it with the conformance check; copy its handler as a start.

    python3 example_server.py --port 8799 --password-file ./page-password [--host 0.0.0.0] [--trusted-proxy 127.0.0.1 --door-key-file KEYFILE]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import app_gate

CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
PAGE = b"<!doctype html><title>Sign in</title><p>Sign in with the page password.</p>"


class Handler(BaseHTTPRequestHandler):
    server: "AppServer"

    def log_message(self, *args) -> None:  # no request lines: a setup code must never reach a log (SI-4, SI-17)
        pass

    def _send(self, status: int, payload: object, cookie: str | None = None, html: bytes | None = None) -> None:
        body = html if html is not None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html is not None else "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in app_gate.security_headers(CSP):
            self.send_header(name, value)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _who(self) -> tuple[bool, str | None]:
        """Is this the user running the app, a signed-in person, or a person the trusted proxy names?"""
        peer = app_gate.peer_kind(self.client_address, self.connection.getsockname())
        if app_gate.is_own(peer, self.headers, self.server.server_port):
            return True, "owner"
        if self.server.trusted_proxy:
            # Behind the door: the door names the person on each request, and no cookie session of the app's own
            # counts (SI-14a), since every app behind the door is sent every other app's cookies.
            named = app_gate.proxy_identity(self.client_address, self.headers, self.server.trusted_proxy,
                                             self.server.door_key)
            return bool(named), named
        return self.server.gate.signed_in(self.headers.get("Cookie")), None

    def do_GET(self) -> None:
        allowed, _ = self._who()
        if self.path == "/api/state":
            return self._send(200, {"ok": True}) if allowed else self._send(401, {"error": "sign in first"})
        if self.path == "/":
            return self._send(200, None, html=PAGE)
        self._send(404, {"error": "no such path"})

    def do_POST(self) -> None:
        gate = self.server.gate
        try:
            given = app_gate.admit_post(self.headers, self.rfile.read)
            secure = app_gate.secure_request(self.headers)
            if self.path == "/api/signout":
                gate.sign_out(self.headers.get("Cookie"))
                return self._send(200, {"signed_in": False}, cookie=gate.cookie_header("", secure))
            if self.path in ("/api/signin", "/api/setup"):
                typed = given.get("password")
                if not isinstance(typed, str):
                    raise app_gate.Refused(400, "send the page password as a string")
                if self.path == "/api/signin":
                    session = gate.sign_in(typed)
                else:
                    session = gate.set_up(str(given.get("code", "")), typed)
                return self._send(200, {"signed_in": True}, cookie=gate.cookie_header(session, secure))
            raise app_gate.Refused(404, "no such path")
        except app_gate.Refused as no:
            self.close_connection = True
            self._send(no.status, {"error": no.reason})


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, host: str, port: int, password_file: Path, trusted_proxy: str | None = None,
                 door_key_file: Path | None = None) -> None:
        self.gate = app_gate.Gate(password_file, cookie="example_session")
        if bool(trusted_proxy) != bool(door_key_file):
            raise SystemExit("--trusted-proxy and --door-key-file go together (SI-14)")
        self.trusted_proxy = trusted_proxy
        self.door_key = app_gate.read_door_key(door_key_file) if door_key_file else None
        if host != app_gate.LOOPBACK and self.gate.stored() is None and not trusted_proxy:
            # SI-2: off loopback, sign-in must be possible before anyone else can reach the app.
            show_setup_link(f"http://{host}:{port}/#setup={self.gate.open_setup()}", password_file)
        super().__init__((host, port), Handler)


def show_setup_link(link: str, password_file: Path) -> None:
    """SI-4: on the terminal that started the app, never in a log. Under a service manager stdout is a log, so the
    link goes to a file only this user can read, beside the password file."""
    if sys.stdout.isatty():
        print(f"setup link: {link}", flush=True)
        return
    path = password_file.with_name(password_file.name + ".setup-link")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(link + "\n")
    print(f"setup link written to {path} (readable by this user only)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=app_gate.LOOPBACK)
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--password-file", type=Path, required=True)
    ap.add_argument("--trusted-proxy")
    ap.add_argument("--door-key-file", type=Path)
    args = ap.parse_args()
    AppServer(args.host, args.port, args.password_file, args.trusted_proxy, args.door_key_file).serve_forever()


if __name__ == "__main__":
    main()
