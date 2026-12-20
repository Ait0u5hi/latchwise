"""The smallest product on local accounts (docs/rules.md, way 2), with app_gate, accounts and audit: the user
running it on this machine, people with accounts, roles, backup codes, invites, reset links and agents with keys.
Copy its handler as a start; draw your own screens.

    python3 example_accounts_server.py --port 8798 --state-dir ./state [--host 0.0.0.0]

Routes (every POST is a JSON object, SI-12):
    GET  /api/signin                      {"setup": bool, "signed_in": bool, "name", "role"}
    POST /api/setup    {code, name, password}           first account, an admin; returns backup codes once
    POST /api/signin   {name, password} or {name, backup_code}
    POST /api/signout
    POST /api/accept   {code, name, password}           an invite
    POST /api/reset    {code, password}                 a reset link
    GET  /api/notes                       role viewer   (the product's own data)
    POST /api/notes    {text}             role editor
    POST /api/admin/invite   {role}                     admin
    POST /api/admin/reset    {account}                  admin
    POST /api/admin/role     {account, role}            admin
    POST /api/admin/delete   {account}                  admin
    POST /api/admin/agent    {name, role}               admin
    POST /api/keys           {account, role, label, days}    a person signed in (admin for others)
    POST /api/keys/revoke    {key}
    GET  /api/export                                    one's own data (admin: ?account=ID)
Agents send `Authorization: Bearer agk_...` and never a cookie (SI-24).
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import app_gate
from accounts import Accounts, Who
from audit import AuditLog
from app_gate import Refused

CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
PAGE = b"<!doctype html><title>Sign in</title><p>Sign in with your account.</p>"
ROLES = ("viewer", "editor", "admin")
OWNER = Who("owner", "owner", "person", "admin", "owner")  # SI-1: the user running it on this machine is an admin


def _text(given: dict, name: str) -> str:
    value = given.get(name)
    if not isinstance(value, str):
        raise Refused(400, f"send {name} as a string")
    return value


class Handler(BaseHTTPRequestHandler):
    server: "AppServer"

    def log_message(self, *args) -> None:  # no request lines: codes and keys never reach a log (SI-17)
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

    def _who(self) -> Who | None:
        accounts = self.server.accounts
        peer = app_gate.peer_kind(self.client_address, self.connection.getsockname())
        if app_gate.is_own(peer, self.headers, self.server.server_port):
            return OWNER
        if self.headers.get("Authorization"):
            return accounts.who_by_key(self.headers.get("Authorization"))  # a key, or no one: never also a cookie
        return accounts.who(self.headers.get("Cookie"))

    def _signed_in(self, session: str, extra: dict | None = None) -> None:
        secure = app_gate.secure_request(self.headers)
        self._send(200, {"signed_in": True, **(extra or {})}, cookie=self.server.accounts.cookie_header(session, secure))

    def do_GET(self) -> None:
        accounts = self.server.accounts
        url = urlsplit(self.path)
        try:
            who = self._who()
            if url.path == "/":
                return self._send(200, None, html=PAGE)
            if url.path == "/api/signin":
                return self._send(200, {"setup": not accounts.has_accounts(), "signed_in": who is not None,
                                        "name": who.name if who else None, "role": who.role if who else None})
            if url.path == "/api/notes":
                accounts.require(who, "viewer")
                return self._send(200, {"notes": self.server.notes})
            if url.path == "/api/export":
                accounts.require(who, "viewer")
                target = parse_qs(url.query).get("account", [who.id])[0]
                if who is OWNER and target == "owner":
                    raise Refused(400, "this machine's user has no account: name one with ?account=ID")
                return self._send(200, accounts.export(who, target))
            raise Refused(404, "no such path")
        except Refused as no:
            self._send(no.status, {"error": no.reason})

    def do_POST(self) -> None:
        accounts = self.server.accounts
        try:
            given = app_gate.admit_post(self.headers, self.rfile.read)
            path = self.path
            if path == "/api/signout":
                accounts.sign_out(self.headers.get("Cookie"))
                secure = app_gate.secure_request(self.headers)
                return self._send(200, {"signed_in": False}, cookie=accounts.cookie_header("", secure))
            if path == "/api/setup":
                session, codes = accounts.set_up(_text(given, "code"), _text(given, "name"), _text(given, "password"))
                (self.server.state_dir / "setup-link").unlink(missing_ok=True)  # used up: nothing left to find
                return self._signed_in(session, {"backup_codes": codes})
            if path == "/api/signin":
                name = _text(given, "name")
                if "backup_code" in given:
                    return self._signed_in(accounts.sign_in_backup(name, _text(given, "backup_code")))
                return self._signed_in(accounts.sign_in(name, _text(given, "password")))
            if path == "/api/accept":
                session, codes = accounts.accept_invite(_text(given, "code"), _text(given, "name"),
                                                        _text(given, "password"))
                return self._signed_in(session, {"backup_codes": codes})
            if path == "/api/reset":
                session, codes = accounts.use_reset(_text(given, "code"), _text(given, "password"))
                return self._signed_in(session, {"backup_codes": codes})
            who = self._who()
            if path == "/api/notes":
                accounts.require(who, "editor")
                self.server.notes.append(_text(given, "text")[:200])
                return self._send(200, {"ok": True})
            if path == "/api/admin/invite":
                return self._send(200, {"link": f"/#invite={accounts.invite(accounts.require(who, 'admin'), _text(given, 'role'))}"})
            if path == "/api/admin/reset":
                return self._send(200, {"link": f"/#reset={accounts.reset_link(accounts.require(who, 'admin'), _text(given, 'account'))}"})
            if path == "/api/admin/role":
                accounts.set_role(accounts.require(who, "admin"), _text(given, "account"), _text(given, "role"))
                return self._send(200, {"ok": True})
            if path == "/api/admin/delete":
                accounts.delete(accounts.require(who, "admin"), _text(given, "account"))
                return self._send(200, {"ok": True})
            if path == "/api/admin/agent":
                return self._send(200, {"account": accounts.add_agent(accounts.require(who, "admin"),
                                                                      _text(given, "name"), _text(given, "role"))})
            if path == "/api/keys":
                who = accounts.require(who, "viewer")
                days = given.get("days", 90)
                if not isinstance(days, int):
                    raise Refused(400, "send days as a whole number")
                key_id, key = accounts.issue_key(who, _text(given, "account"), _text(given, "role"),
                                                 str(given.get("label", "key")), days)
                return self._send(200, {"id": key_id, "key": key})
            if path == "/api/keys/revoke":
                accounts.revoke_key(accounts.require(who, "viewer"), _text(given, "key"))
                return self._send(200, {"ok": True})
            raise Refused(404, "no such path")
        except Refused as no:
            self.close_connection = True
            self._send(no.status, {"error": no.reason})


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, host: str, port: int, state_dir: Path) -> None:
        self.accounts = Accounts(state_dir / "accounts.db", AuditLog(state_dir / "audit.log"), roles=ROLES,
                                 cookie="example_session")
        self.notes: list[str] = []
        self.state_dir = state_dir
        super().__init__((host, port), Handler)
        if not self.accounts.has_accounts():
            # SI-2 and SI-4: before anyone else can reach the product, its first account can be made, by whoever
            # sees where it was started.
            link = f"http://{host}:{self.server_port}/#setup={self.accounts.open_setup()}"
            if sys.stdout.isatty():
                print(f"setup link: {link}", flush=True)
            else:
                path = state_dir / "setup-link"
                path.unlink(missing_ok=True)
                path.touch(mode=0o600)
                path.write_text(link + "\n", encoding="ascii")
                print(f"setup link written to {path} (readable by this user only)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=app_gate.LOOPBACK)
    ap.add_argument("--port", type=int, default=8798)
    ap.add_argument("--state-dir", type=Path, required=True)
    ap.add_argument("--reset", metavar="NAME", help="print a reset link for NAME and exit (owner locked out, SI-19)")
    args = ap.parse_args()
    if args.reset:
        accounts = Accounts(args.state_dir / "accounts.db", AuditLog(args.state_dir / "audit.log"), roles=ROLES)
        print(f"reset link: /#reset={accounts.offline_reset(args.reset)}")
        return
    AppServer(args.host, args.port, args.state_dir).serve_forever()


if __name__ == "__main__":
    main()
