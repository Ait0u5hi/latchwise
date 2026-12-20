"""accounts: local accounts, the default way in (docs/rules.md, way 2). Needs app_gate.py and
audit.py beside it, argon2-cffi, and the standard library's sqlite3.

A product that uses this keeps its own users in one SQLite file: people with a password and backup codes, and agent
accounts that only hold keys. Nothing here talks to another server, so the product stands alone.

    accounts = Accounts(state_dir / "accounts.db", AuditLog(state_dir / "audit.log"), roles=("viewer", "editor", "admin"))
    code = accounts.open_setup()                           # SI-4: print /#setup=<code> where the product started
    session, backup = accounts.set_up(code, name, pw)      # first account, the admin; show backup codes once
    session = accounts.sign_in(name, pw)                   # or accounts.sign_in_backup(name, code)   (SI-19)
    who = accounts.who(cookie_header)                      # Who, or None (SI-8..10)
    who = accounts.who_by_key(authorization_header)        # an agent's key (SI-16, SI-24)
    accounts.require(who, "editor")                        # SI-21: raises Refused(403)

Admins invite people (/#invite=<code>), make one-time reset links (/#reset=<code>, SI-19), change roles, issue and
revoke keys, delete accounts and export one person's data (SI-23). Every change goes to the audit log (SI-22) with
account ids only.

Roles are the product's own words, lowest first; the last one is the admin role. Copy this file unchanged and pin it.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

# Beside each other as plain files, or copied together into a package of the product's: both work unchanged.
if __package__:  # never a fallback by name, which could pick up another module called so
    from . import app_gate
    from .app_gate import Refused
    from .audit import AuditLog
else:
    import app_gate
    from app_gate import Refused
    from audit import AuditLog

VERSION = "2.1.1"  # 2.1.0: change_password returns (session, backup codes); 2.1.1: several processes may open at once
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")  # account names: lower case, no spaces, at most 64
BACKUP_CODES = 10
BACKUP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # 31 letters, nothing that reads as another
BACKUP_LENGTH = 12  # about 59 bits each; guesses also count against SI-7
FRESH_SECONDS = 600  # adding a way in (a key, backup codes, a passkey) needs a sign-in this recent
LINK_SECONDS = {"setup": 24 * 3600, "invite": 7 * 24 * 3600, "reset": 24 * 3600}
KEY_PREFIX = "agk_"
KEY_DAYS_MAX = 366
SESSIONS_PER_ACCOUNT = 32  # one account signing in again and again ends only its own oldest sessions
SESSIONS_MAX = 10_000
SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('person', 'agent')),
    role TEXT NOT NULL, created REAL NOT NULL, generation INTEGER NOT NULL DEFAULT 0,
    password TEXT, owner TEXT);
CREATE TABLE IF NOT EXISTS backup_codes (
    account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, digest BLOB NOT NULL, used REAL);
CREATE TABLE IF NOT EXISTS links (
    digest BLOB PRIMARY KEY, kind TEXT NOT NULL, account TEXT, role TEXT, expires REAL NOT NULL,
    made_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS keys (
    id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    digest BLOB UNIQUE NOT NULL, role TEXT NOT NULL, label TEXT NOT NULL, created REAL NOT NULL,
    expires REAL NOT NULL, revoked REAL, issued_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "replace")).digest()


def _backup_code() -> str:
    return "".join(secrets.choice(BACKUP_ALPHABET) for _ in range(BACKUP_LENGTH))


def _tidy_code(typed: str) -> str:
    return re.sub(r"[\s-]", "", typed).lower()


@dataclass(frozen=True)
class Who:
    """Who a request comes from: an account and the role it has for this request (a key's role may be lower than its
    account's). via: "session" or "key"."""
    id: str
    name: str
    kind: str
    role: str
    via: str
    on_behalf: str | None = None  # an agent account's owner, for the audit log (SI-24)
    since: float | None = None  # when this session's sign-in happened: a step that needs a fresh sign-in checks it

    def fresh(self, now: float, seconds: float = 600) -> bool:
        """Signed in within the last `seconds` with this session (not a key)."""
        return self.via == "session" and self.since is not None and now - self.since <= seconds


class Accounts:
    def __init__(self, db_path: Path, audit: AuditLog, roles: Iterable[str] = ("viewer", "editor", "admin"),
                 cookie: str = "session", clock: Callable[[], float] = time.time) -> None:
        self.roles = tuple(roles)
        if len(self.roles) < 3 or len(set(self.roles)) != len(self.roles):
            raise ValueError("SI-21: at least three distinct roles, lowest first, the admin role last")
        if not re.fullmatch(r"[A-Za-z0-9_]+", cookie):
            raise ValueError("cookie name: letters, digits and _ only")
        self.admin = self.roles[-1]
        self.cookie = cookie
        self.audit = audit
        self.clock = clock
        self.limiter = app_gate.Limiter()
        self.lock = threading.RLock()
        self.sessions: dict[bytes, tuple[float, str, int]] = {}  # digest -> (expires, account id, generation)
        db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not db_path.exists():
            db_path.touch(mode=0o600)
        db_path.chmod(0o600)  # also an existing file: it holds password hashes
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None, timeout=30)
        self.db.execute("PRAGMA foreign_keys = ON")
        # Switching to WAL needs the file to itself for a moment, and SQLite does not wait for that: when several
        # processes open a new file at once, the others retry until the first has switched it.
        for attempt in range(100):
            try:
                self.db.execute("PRAGMA journal_mode = WAL")
                break
            except sqlite3.OperationalError:
                if attempt == 99:
                    raise
                time.sleep(0.05)
        self.db.executescript(SCHEMA)
        # A wrong name still costs one Argon2 check, so timing does not tell which names exist.
        self._decoy = app_gate.hash_password(secrets.token_urlsafe(24))

    # ---------- helpers ----------

    def _rank(self, role: str) -> int:
        try:
            return self.roles.index(role)
        except ValueError:
            raise Refused(400, f"no such role: {role}") from None

    def _all(self, sql: str, *args) -> list:
        """Every use of the one connection goes through the lock: it is shared by the server's threads."""
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def _one(self, sql: str, *args):
        rows = self._all(sql, *args)
        return rows[0] if rows else None

    def _tx(self, *steps: tuple) -> None:
        """Several writes as one transaction: all of them or none."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for sql, args in steps:
                    if args and isinstance(args[0], (list, tuple)):
                        self.db.executemany(sql, args)
                    else:
                        self.db.execute(sql, args)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _account(self, account_id: str):
        return self._one("SELECT id, name, kind, role, generation, password, owner FROM accounts WHERE id = ?",
                         account_id)

    def _admins(self) -> int:
        return self._one("SELECT count(*) FROM accounts WHERE role = ? AND kind = 'person'", self.admin)[0]

    def _new_id(self) -> str:
        return "acc_" + secrets.token_hex(8)

    def _new_session(self, account_id: str, generation: int, at: float) -> str:
        session = secrets.token_hex(32)  # SI-8: 256 bits
        with self.lock:
            live = {k: v for k, v in self.sessions.items() if v[0] > at}
            own = sorted((v[0], k) for k, v in live.items() if v[1] == account_id)
            while len(own) >= SESSIONS_PER_ACCOUNT:
                live.pop(own.pop(0)[1])
            if len(live) >= SESSIONS_MAX:
                counts: dict[str, int] = {}
                for v in live.values():
                    counts[v[1]] = counts.get(v[1], 0) + 1
                busiest = max(counts, key=counts.get)
                live.pop(min((k for k, v in live.items() if v[1] == busiest), key=lambda k: live[k][0]))
            live[_digest(session)] = (at + app_gate.SESSION_SECONDS, account_id, generation)
            self.sessions = live
        return session

    def _new_backup_codes(self, account_id: str) -> list[str]:
        codes = [_backup_code() for _ in range(BACKUP_CODES)]
        self._tx(("DELETE FROM backup_codes WHERE account = ?", (account_id,)),
                 ("INSERT INTO backup_codes (account, digest) VALUES (?, ?)", [(account_id, _digest(c)) for c in codes]))
        return codes

    def _end_sessions(self, account_id: str) -> None:
        """Every session of this account ends: its generation moves on."""
        self._all("UPDATE accounts SET generation = generation + 1 WHERE id = ?", account_id)

    def _make_link(self, kind: str, made_by: str, account: str | None = None, role: str | None = None) -> str:
        code = secrets.token_hex(16)
        at = self.clock()
        self._all("DELETE FROM links WHERE expires <= ?", at)
        self._all("INSERT INTO links (digest, kind, account, role, expires, made_by) VALUES (?, ?, ?, ?, ?, ?)",
                  _digest(code), kind, account, role, at + LINK_SECONDS[kind], made_by)
        return code

    def _find_link(self, kind: str, code: str, at: float):
        """A link of this kind, unexpired, checked before anything else about the request (so a stranger learns
        nothing, such as which names exist, without one). Counted by SI-7 when wrong. Call under self.lock."""
        if not self.limiter.reserve(at):
            raise Refused(429, "too many wrong tries: wait a minute and try again")
        row = self._one("SELECT account, role, made_by FROM links WHERE digest = ? AND kind = ? AND expires > ?",
                        _digest(code), kind, at)
        if row is None:
            raise Refused(403, f"that {kind} link is wrong, used or expired")
        self.limiter.give_back(at)
        return row

    def _drop_link(self, code: str) -> None:
        self._all("DELETE FROM links WHERE digest = ?", _digest(code))

    def _table(self, name: str) -> bool:
        return self._one("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", name) is not None

    def linked(self, account_id: str) -> bool:
        """Is this account the organization's (made by its login server)? Then only that server signs it in."""
        return self._table("identities") and \
            self._one("SELECT 1 FROM identities WHERE account = ?", account_id) is not None

    def _require_fresh(self, by: Who, what: str) -> None:
        if not by.fresh(self.clock(), FRESH_SECONDS):
            raise Refused(401, f"sign in again to {what}")

    def _credential_wipe(self, account_id: str, keep_backup: bool = False) -> list[tuple]:
        """Transaction steps that revoke the account's keys (held or issued) and drop its passkeys and, unless kept,
        its backup codes: every way in a thief could have added with a stolen session."""
        steps = [("UPDATE keys SET revoked = ? WHERE revoked IS NULL AND (account = ? OR issued_by = ?)",
                  (self.clock(), account_id, account_id))]
        if self._table("passkeys"):
            steps.append(("DELETE FROM passkeys WHERE account = ?", (account_id,)))
        if not keep_backup:
            steps.append(("DELETE FROM backup_codes WHERE account = ?", (account_id,)))
        return steps

    def _drop_links_by(self, account_id: str) -> None:
        """Links an account made stop working when it loses the admin role or is deleted."""
        self._all("DELETE FROM links WHERE made_by = ?", account_id)

    def _check_new(self, name: str, password: str) -> None:
        if not NAME.fullmatch(name):
            raise Refused(400, "a name is 1 to 64 lower-case letters, digits, '.', '_' or '-'")
        problem = app_gate.password_problem(password)
        if problem:
            raise Refused(400, problem.replace("page password", "password"))
        if self._one("SELECT 1 FROM accounts WHERE name = ?", name):
            raise Refused(409, "that name is taken")

    # ---------- setup, invites, sign-in (SI-4, SI-7, SI-8, SI-19) ----------

    def has_accounts(self) -> bool:
        return self._one("SELECT count(*) FROM accounts WHERE kind = 'person'")[0] > 0

    def open_setup(self) -> str:
        """The one-time setup code for the first account, only while there is no account. Print /#setup=<code>
        only where the product was started (SI-4)."""
        with self.lock:
            if self.has_accounts():
                raise Refused(409, "there are accounts already: an admin invites people")
            self._all("DELETE FROM links WHERE kind = 'setup'")
            return self._make_link("setup", "setup")

    def set_up(self, code: str, name: str, password: str) -> tuple[str, list[str]]:
        """Make the first account, an admin. Returns its session and its backup codes (show them once)."""
        with self.lock:
            at = self.clock()
            if self.has_accounts():
                raise Refused(409, "there are accounts already: sign in")
            self._find_link("setup", code, at)
            self._check_new(name, password)
            self._drop_link(code)
            account = self._create(name, "person", self.admin, password, at)
            self.audit.record("setup", "account.create", account, role=self.admin)
            return self._new_session(account, 0, at), self._new_backup_codes(account)

    def _create(self, name: str, kind: str, role: str, password: str | None, at: float, owner: str | None = None):
        account = self._new_id()
        stored = app_gate.hash_password(password) if password is not None else None
        self._all("INSERT INTO accounts (id, name, kind, role, created, password, owner) VALUES (?, ?, ?, ?, ?, ?, ?)",
                  account, name, kind, role, at, stored, owner)
        return account

    def invite(self, by: Who, role: str) -> str:
        """An admin's invite link for one new person with this role: /#invite=<code>, good for 7 days, once."""
        self.require_person_admin(by)
        self._rank(role)
        with self.lock:
            code = self._make_link("invite", by.id, role=role)
        self.audit.record(by.id, "invite.create", None, role=role, on_behalf=by.on_behalf)
        return code

    def accept_invite(self, code: str, name: str, password: str) -> tuple[str, list[str]]:
        with self.lock:
            at = self.clock()
            _, role, made_by = self._find_link("invite", code, at)
            self._check_new(name, password)
            self._drop_link(code)
            account = self._create(name, "person", role, password, at)
            self.audit.record(account, "account.create", account, role=role, invited_by=made_by)
            return self._new_session(account, 0, at), self._new_backup_codes(account)

    def sign_in(self, name: str, password: str) -> str:
        """A session for the cookie, or Refused (429 too many, 401 wrong name or password: never which)."""
        at = self.clock()
        if not self.limiter.reserve(at):
            self.audit.record(None, "signin", None, "limited")
            raise Refused(429, "too many wrong tries: wait a minute and try again")
        row = self._one("SELECT id, generation, password FROM accounts WHERE name = ? AND kind = 'person'", name)
        if row and self.linked(row[0]):
            row = None  # the organization's account: only its login server signs it in
        stored = row[2] if row and row[2] else self._decoy
        if not (app_gate.check_password(stored, password) and row and row[2]):
            self.audit.record(row[0] if row else None, "signin", None, "wrong")
            raise Refused(401, "wrong name or password")
        self.limiter.give_back(at)
        self.audit.record(row[0], "signin", None, via="password")
        return self._new_session(row[0], row[1], at)

    def sign_in_backup(self, name: str, typed: str) -> str:
        """Sign in with one backup code, which is then used up (SI-19)."""
        at = self.clock()
        if not self.limiter.reserve(at):
            self.audit.record(None, "signin", None, "limited")
            raise Refused(429, "too many wrong tries: wait a minute and try again")
        with self.lock:
            row = self._one("SELECT id, generation FROM accounts WHERE name = ? AND kind = 'person'", name)
            hit = row and not self.linked(row[0]) and self._one(
                "SELECT rowid FROM backup_codes WHERE account = ? AND digest = ? AND used IS NULL",
                row[0], _digest(_tidy_code(typed)))
            if not hit:
                self.audit.record(row[0] if row else None, "signin", None, "wrong", via="backup")
                raise Refused(401, "wrong name or backup code")
            self._all("UPDATE backup_codes SET used = ? WHERE rowid = ?", at, hit[0])
        self.limiter.give_back(at)
        left = self._one("SELECT count(*) FROM backup_codes WHERE account = ? AND used IS NULL", row[0])[0]
        self.audit.record(row[0], "signin", None, via="backup", left=str(left))
        return self._new_session(row[0], row[1], at)

    def new_backup_codes(self, by: Who) -> list[str]:
        """A signed-in person replaces their own backup codes; the old ones stop working."""
        if by.kind != "person" or by.via != "session":
            raise Refused(403, "backup codes belong to a person signed in")
        self._require_fresh(by, "make new backup codes")
        if self.linked(by.id):
            raise Refused(409, "your organization's login server signs this account in: it has no backup codes")
        with self.lock:
            codes = self._new_backup_codes(by.id)
        self.audit.record(by.id, "backup.renew", by.id)
        return codes

    def change_password(self, by: Who, old: str, new: str) -> tuple[str, list[str]]:
        """Change one's own password. Every session ends, every key the account holds or issued is revoked, its
        passkeys go and its backup codes are replaced: a password change is what someone does who fears a thief.
        Returns a new session and the new backup codes (show them once)."""
        if by.kind != "person" or by.via != "session":
            raise Refused(403, "only a person signed in changes their password")
        at = self.clock()
        if not self.limiter.reserve(at):
            raise Refused(429, "too many wrong tries: wait a minute and try again")
        row = self._account(by.id)
        if not row or not app_gate.check_password(row[5] or self._decoy, old):
            self.audit.record(by.id, "password.change", by.id, "wrong")
            raise Refused(401, "that is not your current password")
        self.limiter.give_back(at)
        problem = app_gate.password_problem(new)
        if problem:
            raise Refused(400, problem.replace("page password", "password"))
        codes = [_backup_code() for _ in range(BACKUP_CODES)]
        with self.lock:
            self._tx(*self._credential_wipe(by.id),
                     ("UPDATE accounts SET password = ?, generation = generation + 1 WHERE id = ?",
                      (app_gate.hash_password(new), by.id)),
                     ("INSERT INTO backup_codes (account, digest) VALUES (?, ?)", [(by.id, _digest(c)) for c in codes]))
            generation = self._account(by.id)[4]
        self.audit.record(by.id, "password.change", by.id)
        return self._new_session(by.id, generation, at), codes

    def reset_link(self, by: Who, account_id: str) -> str:
        """An admin's one-time reset link for a person (/#reset=<code>, 24 hours): the way back in for someone
        locked out."""
        self.require_person_admin(by)
        row = self._account(account_id)
        if not row or row[2] != "person":
            raise Refused(404, "no such person")
        if self.linked(account_id):
            raise Refused(409, "the organization's login server signs this person in: reset them there")
        with self.lock:
            code = self._make_link("reset", by.id, account=account_id)
        self.audit.record(by.id, "reset.create", account_id, on_behalf=by.on_behalf)
        return code

    def use_reset(self, code: str, password: str) -> tuple[str, list[str]]:
        """Choose a new password with a reset link: every session ends, new backup codes are made."""
        with self.lock:
            at = self.clock()
            account, _, made_by = self._find_link("reset", code, at)
            if made_by != "owner" and self.linked(account):
                raise Refused(409, "the organization's login server signs this person in: reset them there")
            problem = app_gate.password_problem(password)
            if problem:
                raise Refused(400, problem.replace("page password", "password"))
            if not self._account(account):
                raise Refused(404, "that account is gone")
            codes = [_backup_code() for _ in range(BACKUP_CODES)]
            # A reset means the account may have been someone else's for a while: keys and passkeys they added go too.
            self._tx(*self._credential_wipe(account), ("DELETE FROM links WHERE digest = ?", (_digest(code),)),
                     ("UPDATE accounts SET password = ?, generation = generation + 1 WHERE id = ?",
                      (app_gate.hash_password(password), account)),
                     ("DELETE FROM backup_codes WHERE account = ?", (account,)),
                     ("INSERT INTO backup_codes (account, digest) VALUES (?, ?)",
                      [(account, _digest(c)) for c in codes]))
            generation = self._account(account)[4]
        self.audit.record(account, "password.reset", account, made_by=made_by)
        return self._new_session(account, generation, at), codes

    def offline_reset(self, name: str) -> str:
        """For the product's command line, run by whoever runs the product: a reset link for any person (also one the
        organization's login server made, for when that server is down and no admin can sign in), even when no
        admin can sign in. It is the last way back in when every admin is locked out; the product prints it, never
        serves it."""
        row = self._one("SELECT id FROM accounts WHERE name = ? AND kind = 'person'", name)
        if not row:
            raise Refused(404, "no such person")
        with self.lock:
            code = self._make_link("reset", "owner", account=row[0])
        self.audit.record("owner", "reset.create", row[0])
        return code

    # ---------- who is asking (SI-8 to SI-10, SI-16, SI-21, SI-24) ----------

    def session_for(self, account_id: str, via: str) -> str:
        """A session for an account another way in has proved (a passkey, the organization's login server)."""
        row = self._account(account_id)
        if not row or row[2] != "person":
            raise Refused(401, "only a person's account gets a session (SI-24)")
        self.audit.record(account_id, "signin", None, via=via)
        return self._new_session(account_id, row[4], self.clock())

    def session_of(self, cookie_header: str | None) -> str | None:
        for pair in (cookie_header or "").split(";"):
            name, sep, value = pair.strip().partition("=")
            if sep and name == self.cookie:
                return value
        return None

    def who(self, cookie_header: str | None) -> Who | None:
        session = self.session_of(cookie_header)
        if not session:
            return None
        with self.lock:
            found = self.sessions.get(_digest(session))
            if not found or found[0] <= self.clock():
                return None
            row = self._account(found[1])
        if not row or row[4] != found[2]:
            return None
        return Who(row[0], row[1], row[2], row[3], "session", since=found[0] - app_gate.SESSION_SECONDS)

    def sign_out(self, cookie_header: str | None) -> None:
        session = self.session_of(cookie_header)
        if not session:
            return
        with self.lock:
            found = self.sessions.pop(_digest(session), None)
        if found:
            self.audit.record(found[1], "signout", None)

    def cookie_header(self, session: str, secure: bool) -> str:
        age = app_gate.SESSION_SECONDS if session else 0
        return (f"{self.cookie}={session}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}"
                + ("; Secure" if secure else ""))

    def who_by_key(self, authorization: str | None) -> Who | None:
        """An agent's key from `Authorization: Bearer agk_...` (SI-16): unrevoked, unexpired, and its account still
        there. The role is the lowest of the key's, the account's, the issuer's now and, for an agent, its owner
        account's now: a key never does more than the people who answer for it may do today."""
        scheme, _, token = (authorization or "").strip().partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token.startswith(KEY_PREFIX):
            return None
        row = self._one("SELECT k.id, k.role, a.id, a.name, a.kind, a.role, a.owner, o.role, i.role FROM keys k "
                        "JOIN accounts a ON a.id = k.account LEFT JOIN accounts o ON o.id = a.owner "
                        "LEFT JOIN accounts i ON i.id = k.issued_by "
                        "WHERE k.digest = ? AND k.revoked IS NULL AND k.expires > ?",
                        _digest(token), self.clock())
        if not row or row[8] is None:
            return None  # no account, or its issuer is gone: the key answers to no one
        caps = [row[1], row[5], row[8]]  # the issuer's role now, too
        if row[4] == "agent":
            caps.append(row[7] or self.roles[0])
        role = min(caps, key=self._rank)
        return Who(row[2], row[3], row[4], role, "key", on_behalf=row[6])

    def allows(self, who: Who | None, needed: str) -> bool:
        return who is not None and self._rank(who.role) >= self._rank(needed)

    def require(self, who: Who | None, needed: str) -> Who:
        """SI-21: the request's role must reach needed, else Refused(401 no one, 403 too low)."""
        if who is None:
            raise Refused(401, "sign in first")
        if not self.allows(who, needed):
            raise Refused(403, f"this needs the {needed} role")
        return who

    def require_person_admin(self, who: Who | None) -> Who:
        """Accounts are managed by people only: an agent, whatever its role, never makes or changes accounts, links
        or agents, so nothing it made can outlive the person who answers for it."""
        self.require(who, self.admin)
        if who.kind != "person":
            raise Refused(403, "accounts are managed by a person, not by an agent's key")
        return who

    # ---------- admin: roles, agents and keys, delete, export (SI-16, SI-21, SI-23, SI-24) ----------

    def list(self, by: Who) -> list[dict]:
        self.require(by, self.admin)
        rows = self._all("SELECT id, name, kind, role, created, owner FROM accounts ORDER BY created")
        return [{"id": r[0], "name": r[1], "kind": r[2], "role": r[3], "created": r[4], "owner": r[5]} for r in rows]

    def set_role(self, by: Who, account_id: str, role: str) -> None:
        self.require_person_admin(by)
        self.change_role(account_id, role, by.id, on_behalf=by.on_behalf)

    def change_role(self, account_id: str, role: str, actor: str, **audit: str) -> None:
        """Every role change goes through here, whoever asks (an admin, or the organization's login server at
        sign-in): the last admin stays, and links made as an admin die with the role."""
        self._rank(role)
        with self.lock:
            row = self._account(account_id)
            if not row:
                raise Refused(404, "no such account")
            if row[3] == role:
                return
            if row[3] == self.admin and role != self.admin and row[2] == "person" and self._admins() <= 1:
                raise Refused(409, "that is the last admin: make another admin first")
            self._all("UPDATE accounts SET role = ? WHERE id = ?", role, account_id)
            if row[3] == self.admin and role != self.admin:
                self._drop_links_by(account_id)  # its invites and reset links were made as an admin
        self.audit.record(actor, "role.change", account_id, role=role, **audit)

    def strip_access(self, account_id: str, actor: str, **audit: str) -> None:
        """End every session of the account and remove every way in it had: keys it holds or issued, passkeys,
        backup codes and the links it made."""
        with self.lock:
            self._tx(("UPDATE accounts SET generation = generation + 1 WHERE id = ?", (account_id,)),
                     *self._credential_wipe(account_id))
            self._drop_links_by(account_id)
        self.audit.record(actor, "access.strip", account_id, **audit)

    def add_agent(self, by: Who, name: str, role: str) -> str:
        """An agent account (SI-24): it never has a password and signs in only with keys. Its owner is the admin who
        made it, recorded with each thing it does."""
        self.require_person_admin(by)
        self._rank(role)
        if not NAME.fullmatch(name):
            raise Refused(400, "a name is 1 to 64 lower-case letters, digits, '.', '_' or '-'")
        with self.lock:
            if self._one("SELECT 1 FROM accounts WHERE name = ?", name):
                raise Refused(409, "that name is taken")
            account = self._create(name, "agent", role, None, self.clock(), owner=by.id)
        self.audit.record(by.id, "account.create", account, role=role, kind="agent", on_behalf=by.on_behalf)
        return account

    def issue_key(self, by: Who, account_id: str, role: str, label: str, days: int = 90) -> tuple[str, str]:
        """A key for an account: (key id, the key, shown once). A person signed in issues keys for their own account;
        an admin also for agent accounts. Never for another person: their key would act, and be logged, as them."""
        if by.via != "session" or by.kind != "person":
            raise Refused(403, "keys are issued by a person signed in, not by another key")
        self._require_fresh(by, "issue a key")
        row = self._account(account_id)
        if not row:
            raise Refused(404, "no such account")
        if account_id != by.id:
            self.require(by, self.admin)
            if row[2] != "agent":
                raise Refused(403, "a key for another person is refused: they issue their own")
        if self._rank(role) > self._rank(row[3]):
            raise Refused(400, "a key's role is at most its account's")
        if not 1 <= days <= KEY_DAYS_MAX:
            raise Refused(400, f"a key lasts 1 to {KEY_DAYS_MAX} days")
        label = label.strip()[:80] or "key"
        key = KEY_PREFIX + secrets.token_urlsafe(32)  # 256 bits
        key_id = "key_" + secrets.token_hex(6)
        at = self.clock()
        if self._rank(role) > self._rank(by.role):
            raise Refused(400, "a key's role is at most its issuer's")
        self._all("INSERT INTO keys (id, account, digest, role, label, created, expires, issued_by) "
                  "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                  key_id, account_id, _digest(key), role, label, at, at + days * 86400, by.id)
        self.audit.record(by.id, "key.issue", account_id, ref=key_id, role=role)
        return key_id, key

    def revoke_key(self, by: Who, key_id: str) -> None:
        row = self._one("SELECT account FROM keys WHERE id = ? AND revoked IS NULL", key_id)
        if not row:
            raise Refused(404, "no such key")
        if row[0] != by.id:
            self.require(by, self.admin)
        self._all("UPDATE keys SET revoked = ? WHERE id = ?", self.clock(), key_id)
        self.audit.record(by.id, "key.revoke", row[0], ref=key_id, on_behalf=by.on_behalf)

    def keys(self, by: Who, account_id: str) -> list[dict]:
        if account_id != by.id:
            self.require(by, self.admin)
        rows = self._all("SELECT id, role, label, created, expires, revoked FROM keys WHERE account = ? "
                         "ORDER BY created", account_id)
        return [{"id": r[0], "role": r[1], "label": r[2], "created": r[3], "expires": r[4], "revoked": r[5]}
                for r in rows]

    def delete(self, by: Who, account_id: str) -> None:
        """SI-23: the account goes, and with it its sessions, keys, backup codes and links at once. The audit log
        keeps only the opaque id."""
        self.require_person_admin(by)
        with self.lock:
            row = self._account(account_id)
            if not row:
                raise Refused(404, "no such account")
            if row[3] == self.admin and row[2] == "person" and self._admins() <= 1:
                raise Refused(409, "that is the last admin: make another admin first")
            agents = [a[0] for a in self._all("SELECT id FROM accounts WHERE owner = ?", account_id)]
            at = self.clock()
            # Its links (as target or maker) and its agents' keys go with it; the agents pass to the admin deleting
            # it, who issues them new keys if they are still wanted.
            self._tx(("DELETE FROM links WHERE account = ? OR made_by = ?", (account_id, account_id)),
                     ("DELETE FROM accounts WHERE id = ?", (account_id,)),
                     ("UPDATE keys SET revoked = ? WHERE revoked IS NULL AND (issued_by = ? OR account IN "
                      "(SELECT id FROM accounts WHERE owner = ?))", (at, account_id, account_id)),
                     ("UPDATE accounts SET owner = ? WHERE owner = ?", (by.id, account_id)))
            self.sessions = {k: v for k, v in self.sessions.items() if v[1] != account_id}
        self.audit.record(by.id, "account.delete", account_id, on_behalf=by.on_behalf, agents=",".join(agents))

    def export(self, by: Who, account_id: str) -> dict:
        """SI-23: one account's data as JSON-ready dict: the account, its keys (no secrets) and its audit lines."""
        if account_id != by.id:
            self.require(by, self.admin)
        row = self._one("SELECT id, name, kind, role, created, owner FROM accounts WHERE id = ?", account_id)
        if not row:
            raise Refused(404, "no such account")
        left = self._one("SELECT count(*) FROM backup_codes WHERE account = ? AND used IS NULL", account_id)[0]
        lines = [line for line in self.audit.lines() if account_id in (line.get("actor"), line.get("target"),
                                                                         line.get("for"), line.get("invited_by"),
                                                                         line.get("made_by"))]
        self.audit.record(by.id, "account.export", account_id, on_behalf=by.on_behalf)
        return {"account": {"id": row[0], "name": row[1], "kind": row[2], "role": row[3], "created": row[4],
                            "owner": row[5], "backup_codes_left": left},
                "keys": self.keys(by, account_id),
                "audit": lines}
