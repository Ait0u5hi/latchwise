"""app_gate: the sign-in mechanics of the latchwise rules (docs/rules.md), for a Python app on the standard library's
http.server or any framework that hands over the peer address, the headers and the body. The checks for this machine's user, the
proxy and requests need only the standard library; the password functions need argon2-cffi.

Copy this file into the app unchanged and pin it (see docs/getting-started.md). It is the gate skill-hall's `ui` uses, which in
turn follows agent-workroom's: the user running it on this machine needs no sign-in; anyone else signs in with the
page password (kept only as an Argon2id hash) or comes through a trusted proxy that names them.

The app keeps its own screens and its own routes. It calls, per request:

    peer = app_gate.peer_kind(client_address, server_address)          # "me" | "here" | "away"
    own = app_gate.is_own(peer, headers, port)                           # SI-1
    who = app_gate.proxy_identity(client_address, headers, trusted, key) # SI-14, or None
    secure = app_gate.secure_request(headers)                            # Secure cookie (SI-9)
    signed = gate.signed_in(headers.get("Cookie"))                       # SI-8..10
    given = app_gate.admit_post(headers, read_body, limit)               # SI-12, raises Refused
    for name, value in app_gate.security_headers(csp): ...              # SI-13

and serves POST /api/signin, /api/setup and /api/signout with gate.sign_in, gate.set_up and gate.sign_out.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from collections import deque
from pathlib import Path
from typing import Callable, Mapping

VERSION = "2.0.0"
LOOPBACK = "127.0.0.1"
PASSWORD_MIN = 15  # SI-5, NIST SP 800-63B-4 for a password used alone
PASSWORD_MAX = 256  # at least 64 must be accepted (SI-5)
# SI-6: Argon2id at OWASP's minimum (19 MiB, two passes, one lane), a 32-byte hash and a 16-byte salt, as a PHC string.
# argon2-cffi is imported only by the password functions, so an app that uses only the local-user, proxy and
# request checks stays on the standard library.
ARGON2 = {"time_cost": 2, "memory_cost": 19456, "parallelism": 1, "hash_len": 32, "salt_len": 16}


def _hasher():
    from argon2 import PasswordHasher, Type
    return PasswordHasher(type=Type.ID, **ARGON2)
STORED = re.compile(r"^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")
TRIES_PER_MINUTE, TRIES_PER_HOUR = 5, 30  # SI-7
SESSION_SECONDS = 7 * 24 * 3600  # SI-9
SESSION_CAP = 256  # SI-8
BODY_LIMIT = 64 * 1024  # SI-12; an app may pass its own, at most BODY_LIMIT_MAX
BODY_LIMIT_MAX = 2 * 1024 * 1024
FORWARDING_HEADERS = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip")
# SI-14: the only headers an app may take a person from, and only with the door's key.
TRUSTED_IDENTITY_HEADERS = ("X-Auth-Request-Email", "X-Auth-Request-User")
DOOR_KEY_HEADER = "X-Front-Door-Key"
DOOR_KEY_MIN = 43  # characters: 256 bits in base64url, or more as hex


class Refused(Exception):
    """A request the gate turns down: an HTTP status and the reason to show."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "replace")).digest()


def _header(headers: Mapping[str, str], name: str) -> str | None:
    """A header by name, case ignored, from any mapping (http.client's Message ignores case already)."""
    got = headers.get(name)
    if got is not None:
        return got
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


# ---------- Passwords (SI-5, SI-6) ----------

def normalize(password: str) -> str:
    """SI-5: NFKC, so the same password typed on another keyboard or system still matches."""
    return unicodedata.normalize("NFKC", password)


def password_problem(chosen: str) -> str | None:
    """Why a new page password cannot be used, or None."""
    chosen = normalize(chosen)
    if len(chosen) < PASSWORD_MIN:
        return f"a page password needs at least {PASSWORD_MIN} characters"
    if len(chosen) > PASSWORD_MAX:
        return f"a page password is at most {PASSWORD_MAX} characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in chosen):
        return "a page password is one line of printable characters"
    return None


def hash_password(password: str) -> str:
    return _hasher().hash(normalize(password))


def check_password(stored: str, typed: str) -> bool:
    """Does typed match the stored hash? A hash that cannot be read, or asks for more than 256 MiB, matches nothing."""
    m = STORED.match(stored.strip())
    if not m:
        return False
    memory, passes, lanes = (int(m.group(i)) for i in (1, 2, 3))
    if not (ARGON2["memory_cost"] <= memory <= 256 * 1024 and ARGON2["time_cost"] <= passes <= 16
            and 1 <= lanes <= 16):
        return False  # below SI-6's floor or absurdly costly: matches nothing
    from argon2.exceptions import Argon2Error, InvalidHashError
    try:
        if _hasher().verify(stored.strip(), normalize(typed)):
            return True
    except (Argon2Error, InvalidHashError, ValueError):
        pass
    if normalize(typed) == typed:
        return False
    # A password set before 1.1.0 was hashed as typed, not normalized: still accept that one form.
    try:
        return _hasher().verify(stored.strip(), typed)
    except (Argon2Error, InvalidHashError, ValueError):
        return False


def read_password(path: Path) -> str | None:
    """The stored hash, or None when there is no password file or it does not hold one hash."""
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if STORED.match(text) else None


def write_password(path: Path, password: str) -> None:
    """Store a hash of password at path, readable by this user only (0600); the folder is made 0700 if missing."""
    problem = password_problem(password)
    if problem:
        raise ValueError(problem)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}-{secrets.token_hex(4)}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(hash_password(password) + "\n")
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def clear_password(path: Path) -> None:
    path.unlink(missing_ok=True)


# ---------- Sessions and the setup link (SI-4, SI-7 to SI-10) ----------

class Limiter:
    """SI-7 for the whole product: at most TRIES_PER_MINUTE wrong guesses a minute and TRIES_PER_HOUR an hour, of
    passwords, setup codes and backup codes together. A try is counted before it is checked, under the lock, so
    parallel guesses cannot all slip in under the limit; a right guess gives its try back."""

    def __init__(self, per_minute: int = TRIES_PER_MINUTE, per_hour: int = TRIES_PER_HOUR) -> None:
        self.per_minute, self.per_hour = per_minute, per_hour
        self.tries: deque[float] = deque()
        self.lock = threading.Lock()

    def reserve(self, at: float) -> bool:
        """Count a try at time at; False (count nothing) when the limit is reached."""
        with self.lock:
            while self.tries and self.tries[0] <= at - 3600:
                self.tries.popleft()
            last_minute = sum(1 for t in self.tries if t > at - 60)
            if last_minute >= self.per_minute or len(self.tries) >= self.per_hour:
                return False
            self.tries.append(at)
            return True

    def give_back(self, at: float) -> None:
        with self.lock:
            try:
                self.tries.remove(at)
            except ValueError:
                pass


class Gate:
    """Who has signed in, the recent wrong guesses, and the one-time setup code. Sessions are random tokens kept in
    memory only, as digests, each made under the hash that was set then; the password file is read at each check,
    so setting a new password or none ends them all."""

    def __init__(self, password_path: Path, cookie: str, clock: Callable[[], float] = time.time) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_]+", cookie):
            raise ValueError("cookie name: letters, digits and _ only")
        self.path = password_path
        self.cookie = cookie
        self.clock = clock
        self.sessions: dict[bytes, tuple[float, bytes]] = {}
        self.limiter = Limiter()
        self.setup: bytes | None = None
        self.lock = threading.Lock()
        self.setup_lock = threading.Lock()

    def stored(self) -> str | None:
        return read_password(self.path)

    def open_setup(self) -> str:
        """Make the one-time setup code, in place of any earlier one. Show it only where the app was started, in a
        URL fragment (/#setup=<code>), never in a log."""
        code = secrets.token_hex(16)
        with self.lock:
            self.setup = _digest(code)
        return code

    def in_setup(self) -> bool:
        with self.lock:
            return self.setup is not None

    def _reserve_try(self, at: float) -> bool:
        return self.limiter.reserve(at)

    def _right_guess(self, at: float) -> None:
        self.limiter.give_back(at)

    def _new_session(self, stored: str, at: float) -> str:
        session = secrets.token_hex(32)  # 256 bits (SI-8)
        with self.lock:
            live = {k: v for k, v in self.sessions.items() if v[0] > at}
            while len(live) >= SESSION_CAP:
                live.pop(min(live, key=lambda k: live[k][0]))
            live[_digest(session)] = (at + SESSION_SECONDS, _digest(stored))
            self.sessions = live
        return session

    def session_of(self, cookie_header: str | None) -> str | None:
        for pair in (cookie_header or "").split(";"):
            name, sep, value = pair.strip().partition("=")
            if sep and name == self.cookie:
                return value
        return None

    def signed_in(self, cookie_header: str | None) -> bool:
        stored = self.stored()
        session = self.session_of(cookie_header)
        if stored is None or not session:
            return False
        with self.lock:
            found = self.sessions.get(_digest(session))
        return found is not None and found[0] > self.clock() and hmac.compare_digest(found[1], _digest(stored))

    def sign_in(self, given: str) -> str:
        """The session for the cookie, or Refused (409 no password, 429 too many, 401 wrong)."""
        stored = self.stored()
        if stored is None:
            raise Refused(409, "no page password yet")
        at = self.clock()
        if not self._reserve_try(at):
            raise Refused(429, "too many wrong passwords: wait a minute and try again")
        if not check_password(stored, given):
            raise Refused(401, "that is not the page password")
        self._right_guess(at)
        return self._new_session(stored, at)

    def set_up(self, code: str, chosen: str) -> str:
        """Choose the first password with the setup code; returns the session for the cookie."""
        with self.setup_lock:
            at = self.clock()
            if self.stored() is not None:
                raise Refused(409, "a page password is already set: sign in with it")
            with self.lock:
                expected = self.setup
            if expected is None:
                raise Refused(403, "the setup link was used already, or there is none: start the app again")
            if not self._reserve_try(at):
                raise Refused(429, "too many wrong tries: wait a minute and try again")
            if not hmac.compare_digest(_digest(code), expected):
                raise Refused(403, "that is not this start's setup link")
            self._right_guess(at)
            problem = password_problem(chosen)
            if problem:
                raise Refused(400, problem)
            try:
                write_password(self.path, chosen)
            except OSError as exc:
                raise Refused(500, f"the new page password could not be kept: {exc.strerror or exc}") from None
            stored = self.stored()
            if stored is None:
                raise Refused(500, "the new page password could not be read back")
            with self.lock:
                self.setup = None
            return self._new_session(stored, at)

    def sign_out(self, cookie_header: str | None) -> None:
        session = self.session_of(cookie_header)
        if session:
            with self.lock:
                self.sessions.pop(_digest(session), None)

    def cookie_header(self, session: str, secure: bool) -> str:
        """Set-Cookie for a new session, or for ending one (session empty). SI-9."""
        age = SESSION_SECONDS if session else 0
        return (f"{self.cookie}={session}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}"
                + ("; Secure" if secure else ""))


# ---------- Who is asking (SI-1, SI-14) ----------

def socket_owner(table: str, local: tuple[str, int], remote: tuple[str, int]) -> int | None:
    """The user id that owns the IPv4 socket with this local and remote address in a /proc/net/tcp table."""
    def place(address: tuple[str, int]) -> str:
        packed = ipaddress.IPv4Address(address[0]).packed
        return f"{int.from_bytes(packed, 'little'):08X}:{address[1]:04X}"

    want = (place(local), place(remote))
    for line in table.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 7 and (fields[1].upper(), fields[2].upper()) == want:
            try:
                return int(fields[7])
            except ValueError:
                return None
    return None


def peer_kind(peer: tuple, here: tuple, table_path: str = "/proc/net/tcp") -> str:
    """"away" (another machine), "me" (a loopback socket the kernel says is this user's) or "here" (anything else on
    this machine, including a system whose socket table cannot be read)."""
    try:
        ip = ipaddress.ip_address(peer[0])
        mine = ipaddress.ip_address(here[0])
    except (ValueError, IndexError, TypeError):
        return "here"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    mine = getattr(mine, "ipv4_mapped", None) or mine
    if not ip.is_loopback:
        return "away"
    if not (isinstance(ip, ipaddress.IPv4Address) and isinstance(mine, ipaddress.IPv4Address)):
        return "here"
    try:
        with open(table_path, encoding="ascii") as f:
            table = f.read()
    except (OSError, UnicodeDecodeError):
        return "here"
    owner = socket_owner(table, (str(ip), int(peer[1])), (str(mine), int(here[1])))
    return "me" if owner == os.getuid() else "here"  # windows-footgun: ok (reached only after /proc/net/tcp was read)


def is_own(peer: str, headers: Mapping[str, str], port: int) -> bool:
    """SI-1: this user's own socket, addressed to 127.0.0.1 or localhost on this port, with no forwarding header."""
    host = (_header(headers, "Host") or "").lower()
    addressed_here = host in (f"{LOOPBACK}:{port}", f"localhost:{port}")
    forwarded = any(_header(headers, h) is not None for h in FORWARDING_HEADERS)
    return peer == "me" and addressed_here and not forwarded


def read_door_key(path: Path) -> str:
    """The key the front door sends this app (SI-14), from a file only this user may read. Raises ValueError when it
    is missing, readable by others or too short, so an app configured for the door fails closed at start."""
    try:
        st = path.stat()
    except OSError as exc:
        raise ValueError(f"{path}: cannot read the door key file ({exc.strerror or exc})") from None
    if st.st_mode & 0o077:
        raise ValueError(f"{path}: the door key file must be readable by its owner only (chmod 600)")
    key = path.read_text(encoding="ascii").strip()
    if len(key) < DOOR_KEY_MIN or not re.fullmatch(r"[A-Za-z0-9_-]+", key):
        raise ValueError(f"{path}: the door key must be at least {DOOR_KEY_MIN} letters, digits, - or _")
    return key


def proxy_identity(peer: tuple, headers: Mapping[str, str], trusted_proxy: str | None, door_key: str | None,
                   header: str = "X-Auth-Request-Email") -> str | None:
    """SI-14: the person the front door names, or None. Believed only when the connection comes from the trusted
    proxy address AND carries the door's key for this app. The address alone proves nothing when the door runs on the
    same machine: any local process connects from 127.0.0.1. Only the headers in TRUSTED_IDENTITY_HEADERS count."""
    if not trusted_proxy or not door_key or header not in TRUSTED_IDENTITY_HEADERS:
        return None
    try:
        if ipaddress.ip_address(peer[0]) != ipaddress.ip_address(trusted_proxy):
            return None
    except (ValueError, IndexError, TypeError):
        return None
    if not hmac.compare_digest(_digest(_header(headers, DOOR_KEY_HEADER) or ""), _digest(door_key)):
        return None
    value = (_header(headers, header) or "").strip()
    return value or None


def secure_request(headers: Mapping[str, str], tls: bool = False) -> bool:
    """Should the cookie be Secure? When the browser reached us over HTTPS: directly (tls), or as a proxy says
    (X-Forwarded-Proto). Believing the header from anyone is safe: it can only add Secure, never take it away."""
    return tls or (_header(headers, "X-Forwarded-Proto") or "").strip().lower() == "https"


# ---------- Requests (SI-12, SI-13) ----------

def admit_post(headers: Mapping[str, str], read: Callable[[int], bytes], limit: int = BODY_LIMIT,
               tls: bool = False) -> dict:
    """A POST is a small JSON object from the page's own origin. Reads the body whole (so the connection stays in
    step) and returns it, or raises Refused (411, 413, 415, 403, 400). tls: this app itself serves HTTPS."""
    if _header(headers, "Transfer-Encoding"):
        raise Refused(411, "send the body with a Content-Length")
    try:
        length = int(_header(headers, "Content-Length") or "")
    except ValueError:
        raise Refused(411, "send the body with a Content-Length") from None
    limit = min(limit, BODY_LIMIT_MAX)
    if not 0 <= length <= limit:
        raise Refused(413, f"a body here is at most {limit} bytes")
    data = read(length) if length else b""
    if not (_header(headers, "Content-Type") or "").lower().startswith("application/json"):
        raise Refused(415, "send JSON (content-type: application/json)")
    origin = _header(headers, "Origin")
    host = _header(headers, "Host") or ""
    scheme = "https" if secure_request(headers, tls) else "http"
    if origin is not None and (not host or origin != f"{scheme}://{host}"):
        raise Refused(403, "changes are taken only from this page's own origin")
    if (_header(headers, "Sec-Fetch-Site") or "same-origin") != "same-origin":
        raise Refused(403, "changes are taken only from this page's own origin")
    try:
        given = json.loads(data.decode("utf-8")) if data else {}
    except (UnicodeDecodeError, ValueError):
        raise Refused(400, "the body is not JSON") from None
    if not isinstance(given, dict):
        raise Refused(400, "the body is not a JSON object")
    return given


def security_headers(csp: str) -> list[tuple[str, str]]:
    """SI-13. The app writes its own CSP (it knows its scripts); it must hold frame-ancestors 'none' and allow no
    inline or eval'd script."""
    if "frame-ancestors 'none'" not in csp:
        raise ValueError("the CSP must hold frame-ancestors 'none'")
    directives = {d.strip().split(" ", 1)[0].lower(): d for d in csp.split(";") if d.strip()}
    script = directives.get("script-src") or directives.get("default-src") or ""
    if "'unsafe-inline'" in script or "'unsafe-eval'" in script:
        raise ValueError("the CSP must not allow inline or eval'd script")
    return [("Content-Security-Policy", csp), ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"), ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Cache-Control", "no-store")]
