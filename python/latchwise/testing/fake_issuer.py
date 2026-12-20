"""A stand-in OpenID Connect login server for tests only, served through the `fetch` hook of oidc.OrgLogin, with no
sockets. It checks what a real one checks (client secret, redirect URI, PKCE S256, one use per code) and lets a test
change the tokens it issues to plant faults. Needs joserfc (comes with Authlib).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse

from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey

ISSUER = "https://login.test/org"


class FakeIssuer:
    __test__ = False  # not a test case

    def __init__(self, client_id: str = "product", client_secret: str = "s3cret-" + "x" * 30,
                 redirect_uri: str = "https://product.test/api/oidc/callback", clock=time.time) -> None:
        self.client_id, self.client_secret, self.redirect_uri = client_id, client_secret, redirect_uri
        self.clock = clock
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "use": "sig", "alg": "RS256"})
        self.codes: dict[str, dict] = {}
        self.tamper: dict = {}  # claims to change in the next ID tokens
        self.sign_with: RSAKey | None = None  # sign with another key (a forged token)
        self.end_session = True

    # ---------- what the browser does ----------

    def log_in(self, authorize_url: str, sub: str, groups: list[str], **claims) -> dict[str, str]:
        """The person signs in at the issuer; returns the callback's query (code and state)."""
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(authorize_url).query))
        assert query["client_id"] == self.client_id and query["redirect_uri"] == self.redirect_uri
        assert query["code_challenge_method"] == "S256" and query["response_type"] == "code"
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"challenge": query["code_challenge"], "nonce": query["nonce"], "sub": sub,
                            "groups": groups, **claims}
        return {"code": code, "state": query["state"]}

    # ---------- what the product fetches ----------

    def fetch(self, url: str, data: bytes | None, headers: dict) -> tuple[int, bytes]:
        if url == ISSUER + "/.well-known/openid-configuration":
            meta = {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                    "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks"}
            if self.end_session:
                meta["end_session_endpoint"] = ISSUER + "/logout"
            return 200, json.dumps(meta).encode()
        if url == ISSUER + "/jwks":
            return 200, json.dumps(KeySet([self.key]).as_dict(private=False)).encode()
        if url == ISSUER + "/token":
            return self._token(data or b"", headers)
        return 404, b"{}"

    def _token(self, data: bytes, headers: dict) -> tuple[int, bytes]:
        form = dict(urllib.parse.parse_qsl(data.decode()))
        user, _, secret = base64.b64decode(headers.get("Authorization", "Basic ")[6:]).decode().partition(":")
        if (urllib.parse.unquote(user), urllib.parse.unquote(secret)) != (self.client_id, self.client_secret):
            return 401, b'{"error":"invalid_client"}'
        held = self.codes.pop(form.get("code", ""), None)
        if not held or form.get("redirect_uri") != self.redirect_uri:
            return 400, b'{"error":"invalid_grant"}'
        verifier = form.get("code_verifier", "")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if challenge != held["challenge"]:
            return 400, b'{"error":"invalid_grant"}'
        now = int(self.clock())
        claims = {"iss": ISSUER, "aud": self.client_id, "iat": now, "exp": now + 300, **held}
        claims.pop("challenge")
        claims.update(self.tamper)
        return 200, json.dumps({"id_token": self.sign(claims), "access_token": "at-" + secrets.token_hex(8),
                                "token_type": "Bearer"}).encode()

    def sign(self, claims: dict) -> str:
        key = self.sign_with or self.key
        return jwt.encode({"alg": "RS256", "kid": key.kid}, claims, key)

    def logout_token(self, sub: str, **extra) -> str:
        now = int(self.clock())
        claims = {"iss": ISSUER, "aud": self.client_id, "iat": now, "exp": now + 120, "jti": secrets.token_hex(8),
                  "sub": sub, "events": {"http://schemas.openid.net/event/backchannel-logout": {}}, **extra}
        return self.sign({k: v for k, v in claims.items() if v is not None})  # None drops a claim
