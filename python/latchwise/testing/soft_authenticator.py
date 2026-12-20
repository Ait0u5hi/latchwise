"""A software passkey for tests only: answers navigator.credentials.create() and .get() options the way a browser and
a platform authenticator would, with an ECDSA P-256 key, "none" attestation, user presence and verification set.
Needs `cryptography` and `cbor2` (both come with webauthn). Never use it to hold a real credential.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

UP, UV, AT = 0x01, 0x04, 0x40


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftAuthenticator:
    def __init__(self, origin: str, user_verified: bool = True, counter: bool = True) -> None:
        self.origin = origin
        self.user_verified = user_verified
        self.counter = counter  # False: always 0, as synced passkeys report, so only the challenge stops a replay
        self.credentials: dict[bytes, tuple[ec.EllipticCurvePrivateKey, str, bytes, int]] = {}

    def _flags(self, extra: int = 0) -> int:
        return UP | (UV if self.user_verified else 0) | extra

    def _client_data(self, kind: str, challenge: str, origin: str | None = None) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin or self.origin,
                           "crossOrigin": False}).encode()

    def create(self, options_json: str, origin: str | None = None) -> dict:
        options = json.loads(options_json)
        rp_id = options["rp"]["id"]
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})
        credential_id = secrets.token_bytes(16)
        user_handle = _unb64(options["user"]["id"])
        self.credentials[credential_id] = (key, rp_id, user_handle, 0)
        auth_data = (hashlib.sha256(rp_id.encode()).digest() + bytes([self._flags(AT)]) + struct.pack(">I", 0)
                     + bytes(16) + struct.pack(">H", len(credential_id)) + credential_id + cose)
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": _b64(credential_id), "rawId": _b64(credential_id), "type": "public-key",
                "response": {"clientDataJSON": _b64(self._client_data("webauthn.create", options["challenge"], origin)),
                             "attestationObject": _b64(attestation), "transports": ["internal"]},
                "clientExtensionResults": {}}

    def get(self, options_json: str, credential_id: bytes | None = None, origin: str | None = None) -> dict:
        options = json.loads(options_json)
        rp_id = options["rpId"]
        if credential_id is None:
            credential_id = next(c for c, v in self.credentials.items() if v[1] == rp_id)
        key, _, user_handle, count = self.credentials[credential_id]
        count += 1 if self.counter else 0
        self.credentials[credential_id] = (key, rp_id, user_handle, count)
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([self._flags()]) + struct.pack(">I", count)
        client_data = self._client_data("webauthn.get", options["challenge"], origin)
        signature = key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": _b64(credential_id), "rawId": _b64(credential_id), "type": "public-key",
                "response": {"clientDataJSON": _b64(client_data), "authenticatorData": _b64(auth_data),
                             "signature": _b64(signature), "userHandle": _b64(user_handle)},
                "clientExtensionResults": {}}
