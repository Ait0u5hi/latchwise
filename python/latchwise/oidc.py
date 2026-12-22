"""oidc: sign-in through the organization's login server (docs/rules.md, way 3; SI-15, SI-20, SI-24),
for products on local accounts. Any OpenID Connect server works: Entra ID, Okta, Google Workspace or Google, authentik,
Keycloak. Needs accounts.py beside it and Authlib (`pip install authlib`): Authlib's PKCE helper
and joserfc, the token library from the same project that replaces `authlib.jose`, which check the ID token.

    org = OrgLogin(accounts, issuer="https://login.example.com/app", client_id="my-app",
                   client_secret=read_secret("MY_APP_OIDC_SECRET"),              # a file or the environment (SI-25)
                   redirect_uri="https://app.example.com/api/oidc/callback",
                   roles={"app-admins": "admin", "engineering": "editor", "everyone": "viewer"})
    url, binding = org.begin()                # redirect the browser there; set binding as a short cookie (below)
    session = org.finish(query, binding)      # on the callback: code + state from the query, the cookie's value
    url = org.sign_out(cookie_header, return_to)  # on POST /api/signout: ends the session here, and gives the
                                              # issuer's sign-out URL for an organization session (else None)
    org.backchannel_logout(logout_token)      # POST from the issuer: ends that person's sessions here

The code flow runs on the server with PKCE (S256), state and nonce; tokens stay on the server and are dropped after
the sign-in (SI-15). The sign-in is bound to the browser that started it: begin() gives a value the product sets as a
cookie (`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`, Lax so the issuer's redirect back carries it), and
finish() refuses a callback without it, so nobody can sign someone else's browser in as themselves (RFC 9700, 4.7).
The ID token alone is kept, in memory beside its session and never written down, as the hint the issuer's sign-out
needs (OpenID Connect RP-Initiated Logout 1.0; Okta refuses a sign-out without it); it goes when the session does. An
account is keyed on (issuer, sub), made at first sign-in, and its role follows the groups claim at each sign-in: the
highest role any of its groups maps to. With no group mapped, the sign-in is refused.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from authlib.common.security import generate_token
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

# Beside each other as plain files, or copied together into a package of the product's: both work unchanged.
if __package__:  # never a fallback by name, which could pick up another module called so
    from .accounts import NAME, Accounts, _digest
    from .app_gate import Refused
else:
    from accounts import NAME, Accounts, _digest
    from app_gate import Refused

VERSION = "2.1.0"
ALGORITHMS = ["RS256", "ES256", "PS256", "EdDSA"]  # never "none", never a shared-secret HS*
PENDING_SECONDS = 600
PENDING_CAP = 4096
LOGOUT_MAX_AGE = 600  # a back-channel logout token older than this (by iat) is refused; jti is kept this long
JWKS_REFETCH_SECONDS = 60  # an unknown key id fetches the issuer's keys again at most this often; just after
# a key rotation, a token under the new key can be refused for up to this long while junk tokens use the refetch up
LEEWAY = 60
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    issuer TEXT NOT NULL, subject TEXT NOT NULL, account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (issuer, subject));
"""
Fetch = Callable[[str, bytes | None, dict], tuple[int, bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect could lead off https: answer it as an error instead
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _fetch(url: str, data: bytes | None, headers: dict) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with _OPENER.open(request, timeout=10) as reply:  # noqa: S310 (the URL is the configured issuer's)
            return reply.status, reply.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(64 * 1024)
    except (urllib.error.URLError, OSError) as exc:
        raise Refused(502, f"the login server cannot be reached: {exc}") from None


def _has_kid(keys: KeySet, kid: str) -> bool:
    try:
        keys.get_by_kid(kid)
        return True
    except (ValueError, KeyError, JoseError):
        return False


def _secure_url(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1"))


class OrgLogin:
    def __init__(self, accounts: Accounts, issuer: str, client_id: str, client_secret: str, redirect_uri: str,
                 roles: dict[str, str], groups_claim: str = "groups", scope: str = "openid profile email groups",
                 fetch: Fetch = _fetch, clock: Callable[[], float] | None = None) -> None:
        if not _secure_url(issuer) or not _secure_url(redirect_uri):
            raise ValueError("the issuer and the redirect URI are https:// (or http://localhost for tests)")
        if not client_id or not client_secret:
            raise ValueError("a client id and a client secret are needed (SI-20, SI-25)")
        for role in roles.values():
            accounts._rank(role)
        self.accounts = accounts
        self.issuer = issuer.rstrip("/")
        self.client_id, self.client_secret, self.redirect_uri = client_id, client_secret, redirect_uri
        self.roles, self.groups_claim, self.scope = dict(roles), groups_claim, scope
        self.fetch = fetch
        self.clock = clock or accounts.clock
        # digest of state -> (nonce, verifier, expires, digest of the browser binding)
        self.pending: dict[bytes, tuple[str, str, float, bytes]] = {}
        self.seen_logout: dict[str, float] = {}  # jti of back-channel logout tokens, against replay
        # digest of a live session this issuer signed in -> (its ID token for the sign-out hint, the issuer's sid).
        # An entry lives only as long as its session in accounts.sessions: that store's caps (per account and in all)
        # bound this one, and every ending there (sign-out, a logout, a role stripped, a deleted account) drops it here.
        self.signed_in: dict[bytes, tuple[str, str | None]] = {}
        self.ended_sids: dict[str, float] = {}  # sid -> when a back-channel logout named it (a sign-in finishing then)
        self.ended_subs: dict[str, float] = {}  # sub -> when a back-channel logout named it
        self.lock = threading.Lock()
        self._meta: dict | None = None
        self._keys: tuple[KeySet, float] | None = None
        self._refetched = 0.0
        with accounts.lock:
            accounts.db.executescript(SCHEMA)

    # ---------- the issuer's metadata and keys ----------

    def _get_json(self, url: str, data: dict | None = None) -> dict:
        if not _secure_url(url):
            raise Refused(502, "the login server named an endpoint that is not https")
        headers = {"Accept": "application/json"}
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode()
            basic = base64.b64encode(f"{urllib.parse.quote(self.client_id, safe='')}:"
                                     f"{urllib.parse.quote(self.client_secret, safe='')}".encode()).decode()
            headers.update({"Content-Type": "application/x-www-form-urlencoded", "Authorization": f"Basic {basic}"})
        status, raw = self.fetch(url, body, headers)
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if status != 200 or not isinstance(parsed, dict):
            raise Refused(502, f"the login server answered {status}")
        return parsed

    def metadata(self) -> dict:
        if self._meta is None:
            meta = self._get_json(self.issuer + "/.well-known/openid-configuration")
            if str(meta.get("issuer", "")).rstrip("/") != self.issuer:
                raise Refused(502, "the login server's metadata names another issuer")
            for need in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not isinstance(meta.get(need), str):
                    raise Refused(502, f"the login server's metadata has no {need}")
            self._meta = meta
        return self._meta

    def _key_set(self, refresh: bool = False) -> KeySet:
        if self._keys is None or refresh or self._keys[1] < self.clock() - 3600:
            self._keys = (KeySet.import_key_set(self._get_json(self.metadata()["jwks_uri"])), self.clock())
        return self._keys[0]

    def _decode(self, token: str) -> dict:
        """Signature against the issuer's keys, then the claims. The keys are fetched again only for a key id they do
        not hold (the issuer rotated), and at most once a minute, so bad tokens cannot make us hammer the issuer."""
        try:
            kid = jws.extract_compact(token.encode()).headers().get("kid")
        except (JoseError, ValueError, AttributeError):
            raise Refused(401, "the login server's token could not be read") from None
        keys = self._key_set()
        if kid is not None and not _has_kid(keys, kid) and \
                self.clock() - self._refetched > JWKS_REFETCH_SECONDS:
            self._refetched = self.clock()
            keys = self._key_set(refresh=True)
        try:
            return jwt.decode(token, keys, algorithms=ALGORITHMS).claims
        except JoseError:
            raise Refused(401, "the login server's token could not be checked") from None
        except ValueError:
            raise Refused(401, "the login server's token could not be read") from None

    def _check_claims(self, claims: dict, nonce: str | None) -> None:
        now = int(self.clock())
        registry = jwt.JWTClaimsRegistry(now=now, leeway=LEEWAY,
                                         iss={"essential": True, "value": self.metadata()["issuer"]},
                                         aud={"essential": True, "value": self.client_id},
                                         sub={"essential": True}, exp={"essential": nonce is not None},
                                         iat={"essential": True})
        try:
            registry.validate(claims)
        except JoseError:
            raise Refused(401, "the login server's token is for another product, expired or malformed") from None
        audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        if (len(audiences) > 1 or "azp" in claims) and claims.get("azp") != self.client_id:
            raise Refused(401, "the token was issued to another party")
        if nonce is not None and not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise Refused(401, "the token's nonce is not this sign-in's")

    # ---------- the code flow ----------

    def begin(self) -> tuple[str, str]:
        """The URL to send the browser to, and the value to set as its sign-in cookie (see above). state, nonce and
        the PKCE verifier stay here."""
        meta = self.metadata()
        state, nonce, verifier, binding = generate_token(43), generate_token(43), generate_token(64), generate_token(43)
        at = self.clock()
        with self.lock:
            live = {k: v for k, v in self.pending.items() if v[2] > at}
            while len(live) >= PENDING_CAP:
                live.pop(min(live, key=lambda k: live[k][2]))
            live[hashlib.sha256(state.encode()).digest()] = (nonce, verifier, at + PENDING_SECONDS,
                                                             hashlib.sha256(binding.encode()).digest())
            self.pending = live
        query = urllib.parse.urlencode({
            "response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
            "scope": self.scope, "state": state, "nonce": nonce,
            "code_challenge": create_s256_code_challenge(verifier), "code_challenge_method": "S256"})
        sep = "&" if "?" in meta["authorization_endpoint"] else "?"
        return meta["authorization_endpoint"] + sep + query, binding

    def finish(self, query: dict[str, str], binding: str | None) -> str:
        """The callback: check state (once), trade the code for tokens, check the ID token, find or make the
        account by (issuer, sub), set its role from its groups, and start a session. Tokens are then dropped."""
        state = query.get("state") or ""
        with self.lock:
            held = self.pending.pop(hashlib.sha256(state.encode()).digest(), None)
        if held is None or held[2] <= self.clock():
            raise Refused(403, "that sign-in is unknown, used or expired: start again")
        if not binding or not secrets.compare_digest(hashlib.sha256(binding.encode()).digest(), held[3]):
            raise Refused(403, "that sign-in was started in another browser: start again here")
        if query.get("error"):
            self.accounts.audit.record(None, "signin", None, "refused", via="oidc")
            raise Refused(401, "the login server did not sign you in")
        nonce, verifier = held[0], held[1]
        tokens = self._get_json(self.metadata()["token_endpoint"], {
            "grant_type": "authorization_code", "code": query.get("code") or "", "redirect_uri": self.redirect_uri,
            "code_verifier": verifier})
        if not isinstance(tokens.get("id_token"), str):
            raise Refused(502, "the login server sent no ID token")
        claims = self._decode(tokens["id_token"])
        self._check_claims(claims, nonce)
        session = self._sign_in(claims)
        sid = claims.get("sid")
        sid = sid if isinstance(sid, str) and sid else None
        subject, issued = str(claims["sub"]), claims.get("iat")
        with self.lock:
            self._prune()
            # A logout that landed while this sign-in was finishing: by its sid, or by its sub for a token issued
            # no later than the logout (Back-Channel Logout 1.0, 2.4: a logout token may name either or both).
            ended = (sid is not None and sid in self.ended_sids) or (
                subject in self.ended_subs and isinstance(issued, (int, float))
                and issued <= self.ended_subs[subject])
            if not ended:
                self.signed_in[_digest(session)] = (tokens["id_token"], sid)
        if ended:  # the issuer ended this session while the sign-in was finishing
            self.accounts.sign_out(f"{self.accounts.cookie}={session}")
            raise Refused(401, "your organization signed you out: sign in again")
        return session

    def _prune(self) -> None:
        """Keep only entries whose session is still live in accounts (called with self.lock held)."""
        at = self.clock()
        self.ended_sids = {k: v for k, v in self.ended_sids.items() if v > at - LOGOUT_MAX_AGE - LEEWAY}
        self.ended_subs = {k: v for k, v in self.ended_subs.items() if v > at - LOGOUT_MAX_AGE - LEEWAY}
        if not self.signed_in:
            return
        with self.accounts.lock:
            sessions = {k: self.accounts.sessions[k] for k in self.signed_in if k in self.accounts.sessions}
        ids = sorted({s[1] for s in sessions.values()})
        generations: dict[str, int] = {}
        for start in range(0, len(ids), 500):  # only the accounts held entries point to, in bounded queries
            chunk = ids[start:start + 500]
            marks = ",".join("?" * len(chunk))  # placeholders only: the ids are bound, never written into the SQL
            generations.update(self.accounts._all(
                f"SELECT id, generation FROM accounts WHERE id IN ({marks})", *chunk))  # noqa: S608
        self.signed_in = {k: v for k, v in self.signed_in.items()
                          if (s := sessions.get(k)) and s[0] > at and generations.get(s[1]) == s[2]}

    def _role_for(self, claims: dict) -> str | None:
        groups = claims.get(self.groups_claim)
        if isinstance(groups, str):
            groups = [groups]
        if not isinstance(groups, list):
            return None  # absent, or a shape no standard issuer sends: no role
        mapped = [self.roles[g] for g in groups if isinstance(g, str) and g in self.roles]
        return max(mapped, key=self.accounts._rank) if mapped else None

    def _new_name(self, claims: dict) -> str:
        wanted = str(claims.get("preferred_username") or str(claims.get("email") or "").split("@")[0] or "user")
        base = re.sub(r"[^a-z0-9._-]", "-", wanted.lower()).strip("-._")[:48] or "user"
        name = base
        while self.accounts._one("SELECT 1 FROM accounts WHERE name = ?", name) or not NAME.fullmatch(name):
            name = f"{base}-{secrets.token_hex(2)}"
        return name

    def _sign_in(self, claims: dict) -> str:
        subject = str(claims["sub"])
        role = self._role_for(claims)
        with self.accounts.lock:
            row = self.accounts._one("SELECT account FROM identities WHERE issuer = ? AND subject = ?",
                                     self.issuer, subject)
            account = row[0] if row else None
            if role is None:
                if account:  # SI-20: no mapped group, no role: what it held before ends now
                    self.accounts.strip_access(account, "issuer", via="oidc")
                self.accounts.audit.record(account, "signin", None, "no-role", via="oidc")
                raise Refused(403, "your organization has not given you a role in this product")
            if account is None:
                account = self.accounts._create(self._new_name(claims), "person", role, None, self.clock())
                self.accounts._all("INSERT INTO identities (issuer, subject, account) VALUES (?, ?, ?)",
                                   self.issuer, subject, account)
                self.accounts.audit.record(account, "account.create", account, role=role, via="oidc")
            else:
                # The same guards as an admin's change: the last admin stays, links made as admin go. When the
                # issuer would demote the only admin, the role stays (the product is never without one) but this
                # sign-in is refused and everything the account had ends: an admin must be made, then it signs in.
                try:
                    self.accounts.change_role(account, role, "issuer", via="oidc")
                except Refused as no:
                    if no.status != 409:
                        raise
                    self.accounts.strip_access(account, "issuer", via="oidc", reason="last-admin")
                    self.accounts.audit.record(account, "signin", None, "last-admin", via="oidc")
                    raise
        return self.accounts.session_for(account, "oidc")

    # ---------- sign-out ----------

    def sign_out(self, cookie_header: str | None, return_to: str | None = None) -> str | None:
        """Sign-out for every session (SI-10): the session ends here. For a session this issuer signed in, returns the
        URL to send the browser to so its session at the issuer ends too, with the ID token as the hint; None for any
        other session, or when the issuer has no end-session endpoint. return_to must be registered at the issuer."""
        session = self.accounts.session_of(cookie_header)
        held = None
        if session:
            with self.lock:
                self._prune()
                held = self.signed_in.pop(_digest(session), None)
        self.accounts.sign_out(cookie_header)
        if held is None:
            return None
        return self.end_session_url(return_to, held[0])

    def end_session_url(self, return_to: str | None = None, id_token: str | None = None) -> str | None:
        """The issuer's sign-out URL (OpenID Connect RP-Initiated Logout 1.0), if it offers one. Prefer sign_out(),
        which passes the session's ID token as id_token_hint; some issuers (Okta) refuse a sign-out without it."""
        endpoint = self.metadata().get("end_session_endpoint")
        if not isinstance(endpoint, str) or not _secure_url(endpoint):
            return None
        params = {"client_id": self.client_id}
        if id_token:
            params["id_token_hint"] = id_token
        if return_to:
            params["post_logout_redirect_uri"] = return_to
        return endpoint + ("&" if "?" in endpoint else "?") + urllib.parse.urlencode(params)

    def backchannel_logout(self, logout_token: str) -> int:
        """The issuer's back-channel logout (OpenID Connect Back-Channel Logout 1.0): check the logout token and end
        every session of the account it names. Returns how many accounts were signed out (0 or 1)."""
        claims = self._decode(logout_token)
        self._check_claims({**claims, "sub": claims.get("sub") or "-"}, None)
        events = claims.get("events")
        if not isinstance(events, dict) or BACKCHANNEL_EVENT not in events or "nonce" in claims:
            raise Refused(400, "that is not a back-channel logout token")
        jti = str(claims.get("jti") or "")
        at = self.clock()
        issued = claims.get("iat")
        if not isinstance(issued, (int, float)) or not at - LOGOUT_MAX_AGE <= issued <= at + LEEWAY:
            raise Refused(400, "that logout token is too old or from the future")
        expires = claims.get("exp")  # REQUIRED in a logout token (Back-Channel Logout 1.0, 2.4)
        if not isinstance(expires, (int, float)) or expires < at - LEEWAY:
            raise Refused(400, "that logout token has no expiry or has expired")
        with self.lock:
            self.seen_logout = {k: v for k, v in self.seen_logout.items() if v > at - LOGOUT_MAX_AGE - LEEWAY}
            if not jti or jti in self.seen_logout:
                raise Refused(400, "that logout token has no id or was used already")
            self.seen_logout[jti] = at
        sid = claims.get("sid")
        if not claims.get("sub"):
            # A logout by the issuer's session id only: end the sessions that issuer session signed in here.
            if not isinstance(sid, str) or not sid:
                raise Refused(400, "that logout token names neither sub nor sid")
            with self.lock:
                self.ended_sids[sid] = at
                gone = [k for k, v in self.signed_in.items() if v[1] == sid]
                for k in gone:
                    self.signed_in.pop(k)
            ended = set()
            with self.accounts.lock:
                for k in gone:
                    found = self.accounts.sessions.pop(k, None)
                    if found:
                        ended.add(found[1])
            for account in sorted(ended):
                self.accounts.audit.record("issuer", "signout", account, via="backchannel")
            return len(ended)
        row = self.accounts._one("SELECT account FROM identities WHERE issuer = ? AND subject = ?",
                                 self.issuer, str(claims["sub"]))
        with self.lock:
            self.ended_subs[str(claims["sub"])] = at
            if isinstance(sid, str) and sid:
                self.ended_sids[sid] = at
        if not row:
            return 0
        with self.accounts.lock:
            self.accounts._end_sessions(row[0])
        with self.lock:
            self._prune()  # the ended sessions' ID tokens go with them
        self.accounts.audit.record("issuer", "signout", row[0], via="backchannel")
        return 1


def read_secret(env_name: str, file_env_name: str | None = None) -> str:
    """SI-25: a secret from a 0600 file named by <NAME>_FILE, or else from the environment variable itself."""
    import os
    from pathlib import Path
    file_name = os.environ.get(file_env_name or env_name + "_FILE")
    if file_name:
        path = Path(file_name)
        if path.stat().st_mode & 0o077:
            raise ValueError(f"{path}: a secret file is readable by its owner only (chmod 600)")
        return path.read_text(encoding="utf-8").strip()
    value = os.environ.get(env_name, "")
    if not value:
        raise ValueError(f"set {env_name} or {env_name}_FILE")
    return value

