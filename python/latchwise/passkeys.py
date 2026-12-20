"""passkeys: passkey sign-in for local accounts (docs/rules.md, SI-18), on the locked WebAuthn library
(Duo Labs py_webauthn, `pip install webauthn`). Needs accounts.py beside it.

    keys = Passkeys(accounts, rp_id="skills.example.com", rp_name="Skill Hall", origins=["https://skills.example.com"])
    options = keys.begin_register(who)              # JSON for navigator.credentials.create()
    keys.finish_register(who, credential, "laptop") # the browser's answer; several passkeys per account
    options = keys.begin_signin()                   # JSON for navigator.credentials.get(); discoverable, no name asked
    session = keys.finish_signin(credential)        # a session, as Accounts.sign_in gives

The relying party is the product's host name; passkeys work only over HTTPS or on localhost. Adding one needs
a sign-in within the last ten minutes, and a password reset removes the account's passkeys. User verification is
always required (a passkey here is the only factor). Each challenge works once and for five minutes. A failed passkey
sign-in counts against the product's guess limit (SI-7). Deleting an account deletes its passkeys.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from typing import Any

from webauthn import (generate_authentication_options, generate_registration_options, options_to_json,
                      verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, parse_client_data_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

# Beside each other as plain files, or copied together into a package of the product's: both work unchanged.
if __package__:  # never a fallback by name, which could pick up another module called so
    from .accounts import Accounts, Who
    from .app_gate import Refused
else:
    from accounts import Accounts, Who
    from app_gate import Refused

VERSION = "2.0.0"
CHALLENGE_SECONDS = 300
PENDING_CAP = 256
PASSKEYS_PER_ACCOUNT = 20
FRESH_SECONDS = 600  # adding a passkey needs a sign-in this recent
SCHEMA = """
CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY, credential BLOB UNIQUE NOT NULL,
    account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, label TEXT NOT NULL, created REAL NOT NULL, used REAL);
"""


def _credential_json(credential: Any) -> dict:
    if isinstance(credential, (bytes, str)):
        try:
            credential = json.loads(credential)
        except ValueError:
            raise Refused(400, "the passkey answer is not JSON") from None
    if not isinstance(credential, dict):
        raise Refused(400, "the passkey answer is not a JSON object")
    return credential


def _challenge_of(credential: dict) -> bytes:
    try:
        client_data = base64url_to_bytes(credential["response"]["clientDataJSON"])
        return parse_client_data_json(client_data).challenge
    except (KeyError, TypeError, ValueError, WebAuthnException):
        raise Refused(400, "the passkey answer has no readable client data") from None


class Passkeys:
    def __init__(self, accounts: Accounts, rp_id: str, rp_name: str, origins: list[str]) -> None:
        if not rp_id or "/" in rp_id or ":" in rp_id:
            raise ValueError("rp_id is the product's host name, without scheme or port")
        if not origins or not all(o.startswith(("https://", "http://localhost")) for o in origins):
            raise ValueError("passkeys work only over https:// or on http://localhost (SI-18)")
        self.accounts = accounts
        self.rp_id, self.rp_name, self.origins = rp_id, rp_name, list(origins)
        self.pending: dict[bytes, tuple[str, str | None, float]] = {}  # digest of challenge -> (kind, account, expires)
        self.lock = threading.Lock()
        with accounts.lock:
            accounts.db.executescript(SCHEMA)

    def _hold(self, kind: str, account: str | None, challenge: bytes) -> None:
        at = self.accounts.clock()
        with self.lock:
            live = {k: v for k, v in self.pending.items() if v[2] > at}
            while len(live) >= PENDING_CAP:
                live.pop(min(live, key=lambda k: live[k][2]))
            live[hashlib.sha256(challenge).digest()] = (kind, account, at + CHALLENGE_SECONDS)
            self.pending = live

    def _take(self, kind: str, challenge: bytes, account: str | None) -> bool:
        """Use up a pending challenge of this kind (and, for a registration, this account)."""
        with self.lock:
            held = self.pending.pop(hashlib.sha256(challenge).digest(), None)
        return bool(held and held[0] == kind and held[1] == account and held[2] > self.accounts.clock())

    # ---------- registration ----------

    def begin_register(self, who: Who) -> str:
        """Options for navigator.credentials.create(), as JSON. Only a person who signed in within the last ten
        minutes adds a passkey, so a stolen session cannot plant a way back in."""
        if who.kind != "person" or who.via != "session":
            raise Refused(403, "a person signed in adds their own passkeys")
        if not who.fresh(self.accounts.clock(), FRESH_SECONDS):
            raise Refused(401, "sign in again to add a passkey")
        if self.accounts.linked(who.id):
            raise Refused(409, "your organization's login server signs this account in: add passkeys there")
        have = self.accounts._all("SELECT credential FROM passkeys WHERE account = ?", who.id)
        if len(have) >= PASSKEYS_PER_ACCOUNT:
            raise Refused(409, f"an account holds at most {PASSKEYS_PER_ACCOUNT} passkeys")
        options = generate_registration_options(
            rp_id=self.rp_id, rp_name=self.rp_name, user_name=who.name, user_id=who.id.encode(),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=row[0]) for row in have])
        self._hold("register", who.id, options.challenge)
        return options_to_json(options)

    def finish_register(self, who: Who, credential: Any, label: str = "passkey") -> str:
        if who.kind != "person" or who.via != "session":
            raise Refused(403, "a person signed in adds their own passkeys")
        answer = _credential_json(credential)
        challenge = _challenge_of(answer)
        if not self._take("register", challenge, who.id):
            raise Refused(403, "that passkey request is unknown, used or expired: start again")
        try:
            verified = verify_registration_response(
                credential=answer, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origins, require_user_verification=True)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            self.accounts.audit.record(who.id, "passkey.add", who.id, "refused")
            raise Refused(400, "the passkey could not be checked") from None
        passkey_id = "pk_" + secrets.token_hex(6)
        try:
            self.accounts._all("INSERT INTO passkeys (id, credential, account, public_key, sign_count, label, created) "
                               "VALUES (?, ?, ?, ?, ?, ?, ?)", passkey_id, verified.credential_id, who.id,
                               verified.credential_public_key, verified.sign_count, label.strip()[:80] or "passkey",
                               self.accounts.clock())
        except Exception as exc:  # sqlite3.IntegrityError: the same authenticator twice
            if "UNIQUE" in str(exc):
                raise Refused(409, "that passkey is already on an account") from None
            raise
        self.accounts.audit.record(who.id, "passkey.add", who.id, ref=passkey_id)
        return passkey_id

    # ---------- sign-in ----------

    def begin_signin(self) -> str:
        """Options for navigator.credentials.get(), as JSON: any passkey of this product (discoverable)."""
        options = generate_authentication_options(rp_id=self.rp_id,
                                                  user_verification=UserVerificationRequirement.REQUIRED)
        self._hold("signin", None, options.challenge)
        return options_to_json(options)

    def finish_signin(self, credential: Any) -> str:
        """A session for the account the passkey belongs to, or Refused (429, 401)."""
        at = self.accounts.clock()
        if not self.accounts.limiter.reserve(at):
            self.accounts.audit.record(None, "signin", None, "limited", via="passkey")
            raise Refused(429, "too many wrong tries: wait a minute and try again")
        answer = _credential_json(credential)
        challenge = _challenge_of(answer)
        try:
            raw_id = base64url_to_bytes(answer["rawId"])
        except (KeyError, TypeError, ValueError):
            raise Refused(400, "the passkey answer has no credential id") from None
        row = self.accounts._one("SELECT id, account, public_key, sign_count FROM passkeys WHERE credential = ?",
                                 raw_id)
        if row is not None and self.accounts.linked(row[1]):
            row = None  # the organization's account: only its login server signs it in
        if not self._take("signin", challenge, None) or row is None:
            self.accounts.audit.record(None, "signin", None, "wrong", via="passkey")
            raise Refused(401, "that passkey is not known here, or the request expired")
        try:
            verified = verify_authentication_response(
                credential=answer, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origins, credential_public_key=row[2], credential_current_sign_count=row[3],
                require_user_verification=True)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            self.accounts.audit.record(row[1], "signin", None, "wrong", via="passkey")
            raise Refused(401, "the passkey could not be checked") from None
        self.accounts.limiter.give_back(at)
        self.accounts._all("UPDATE passkeys SET sign_count = ?, used = ? WHERE id = ?", verified.new_sign_count, at,
                           row[0])
        return self.accounts.session_for(row[1], "passkey")

    # ---------- listing and removal ----------

    def list(self, who: Who, account_id: str | None = None) -> list[dict]:
        account_id = account_id or who.id
        if account_id != who.id:
            self.accounts.require_person_admin(who)
        rows = self.accounts._all("SELECT id, label, created, used FROM passkeys WHERE account = ? ORDER BY created",
                                  account_id)
        return [{"id": r[0], "label": r[1], "created": r[2], "used": r[3]} for r in rows]

    def remove(self, who: Who, passkey_id: str) -> None:
        row = self.accounts._one("SELECT account FROM passkeys WHERE id = ?", passkey_id)
        if not row:
            raise Refused(404, "no such passkey")
        if row[0] != who.id:
            self.accounts.require_person_admin(who)
        self.accounts._all("DELETE FROM passkeys WHERE id = ?", passkey_id)
        self.accounts.audit.record(who.id, "passkey.remove", row[0], ref=passkey_id)

