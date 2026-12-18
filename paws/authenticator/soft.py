"""Protocol-mode software authenticator (the "fake phone").

It produces WebAuthn registration (attestation) and authentication
(assertion) responses in the same JSON shape that a browser's
``PublicKeyCredential.toJSON()`` returns, so it can talk directly to an RP's
JSON endpoints - no browser, no physical key.

It can also produce *non-conforming* responses on purpose (adversary A4 in
the threat model) through a :class:`Mutation`, so PAWS can confirm that the
RP enforces every verification step of WebAuthn §7.1 / §7.2.

Counter behaviour defaults to ``zero`` - the way synced passkeys from Apple,
Google and Microsoft report signCount=0 - which means a replayed assertion
can only be stopped by single-use challenges (see check PK-06).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field, replace

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

UP, UV, BE, BS, AT = 0x01, 0x04, 0x08, 0x10, 0x40
PAWS_AAGUID = bytes.fromhex("50415753000000000000000000000001")  # "PAWS"...01


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


@dataclass
class Mutation:
    """Deliberate deviations from the WebAuthn specification.

    Every field left as ``None``/``False`` keeps the conforming behaviour.
    """
    origin: str | None = None            # clientData.origin
    ceremony_type: str | None = None     # clientData.type
    challenge: str | None = None         # clientData.challenge
    rp_id: str | None = None             # used for authData.rpIdHash
    flags: int | None = None             # override authenticator flags byte
    corrupt_signature: bool = False      # flip bits in the assertion signature
    credential_id: bytes | None = None   # force a specific credential ID at registration
    omit_user_handle: bool = False

    def describe(self) -> str:
        parts = []
        for k, v in self.__dict__.items():
            if v not in (None, False):
                parts.append(f"{k}={'<bytes>' if isinstance(v, bytes) else v}")
        return ", ".join(parts) or "conforming"


CONFORMING = Mutation()


@dataclass
class SoftCredential:
    credential_id: bytes
    private_key: ec.EllipticCurvePrivateKey = field(repr=False)
    rp_id: str
    user_handle: bytes | None
    owner: str                     # persona name - PAWS' own bookkeeping
    label: str = "passkey"
    sign_count: int = 0
    device: str = "device-1"

    @property
    def id(self) -> str:
        return b64u(self.credential_id)

    def cose_public_key(self) -> bytes:
        nums = self.private_key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1,
                            -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})


class SoftwareAuthenticator:
    mode = "protocol"
    supports_mutation = True

    def __init__(self, origin: str, rp_id: str, *, counter_mode: str = "zero",
                 backup: bool = True) -> None:
        self.origin = origin
        self.rp_id = rp_id
        self.counter_mode = counter_mode     # "zero" (synced) or "increment" (device-bound)
        self.backup = backup

    # ------------------------------------------------------------ helpers
    def _flags(self, attested: bool) -> int:
        f = UP | UV
        if self.backup:
            f |= BE | BS
        if attested:
            f |= AT
        return f

    def _client_data(self, ctype: str, challenge: str, m: Mutation) -> bytes:
        cd = {"type": m.ceremony_type or ctype,
              "challenge": m.challenge if m.challenge is not None else challenge,
              "origin": m.origin or self.origin,
              "crossOrigin": False}
        return json.dumps(cd, separators=(",", ":")).encode()

    def _rp_hash(self, rp_id: str, m: Mutation) -> bytes:
        return hashlib.sha256((m.rp_id or rp_id).encode()).digest()

    # ------------------------------------------------------- registration
    def make_credential(self, options: dict, owner: str, *, mutation: Mutation = CONFORMING,
                        label: str = "passkey", device: str = "device-1"
                        ) -> tuple[dict, SoftCredential]:
        pk = options.get("publicKey", options)
        rp_id = (pk.get("rp") or {}).get("id") or self.rp_id
        user_handle = unb64u(pk["user"]["id"]) if pk.get("user", {}).get("id") else None
        algs = [p.get("alg") for p in pk.get("pubKeyCredParams", [])]
        if algs and -7 not in algs:
            raise ValueError("RP does not accept ES256; software authenticator only supports ES256")
        key = ec.generate_private_key(ec.SECP256R1())
        cred_id = mutation.credential_id or os.urandom(32)
        cred = SoftCredential(cred_id, key, rp_id, user_handle, owner, label, 0, device)

        client_data = self._client_data("webauthn.create", pk["challenge"], mutation)
        flags = mutation.flags if mutation.flags is not None else self._flags(attested=True)
        flags |= AT  # attested credential data is always present structurally
        auth_data = (self._rp_hash(rp_id, mutation) + bytes([flags]) + (0).to_bytes(4, "big")
                     + PAWS_AAGUID + len(cred_id).to_bytes(2, "big") + cred_id
                     + cred.cose_public_key())
        att_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        response = {
            "id": b64u(cred_id), "rawId": b64u(cred_id), "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {"clientDataJSON": b64u(client_data),
                         "attestationObject": b64u(att_obj),
                         "transports": ["internal", "hybrid"]},
            "clientExtensionResults": {},
        }
        return response, cred

    # ----------------------------------------------------- authentication
    def get_assertion(self, options: dict, cred: SoftCredential, *,
                      mutation: Mutation = CONFORMING) -> dict:
        pk = options.get("publicKey", options)
        rp_id = pk.get("rpId") or cred.rp_id
        if self.counter_mode == "increment":
            cred.sign_count += 1
        client_data = self._client_data("webauthn.get", pk["challenge"], mutation)
        flags = mutation.flags if mutation.flags is not None else self._flags(attested=False)
        auth_data = (self._rp_hash(rp_id, mutation) + bytes([flags & ~AT])
                     + cred.sign_count.to_bytes(4, "big"))
        signed = auth_data + hashlib.sha256(client_data).digest()
        signature = cred.private_key.sign(signed, ec.ECDSA(hashes.SHA256()))
        if mutation.corrupt_signature:
            sig = bytearray(signature)
            sig[-1] ^= 0xFF
            sig[-2] ^= 0x55
            signature = bytes(sig)
        response = {"clientDataJSON": b64u(client_data),
                    "authenticatorData": b64u(auth_data),
                    "signature": b64u(signature)}
        if cred.user_handle and not mutation.omit_user_handle:
            response["userHandle"] = b64u(cred.user_handle)
        return {"id": cred.id, "rawId": cred.id, "type": "public-key",
                "authenticatorAttachment": "platform", "response": response,
                "clientExtensionResults": {}}

    def clone_with(self, **kw) -> "SoftwareAuthenticator":
        new = SoftwareAuthenticator(self.origin, self.rp_id, counter_mode=self.counter_mode,
                                    backup=self.backup)
        for k, v in kw.items():
            setattr(new, k, v)
        return new


__all__ = ["SoftwareAuthenticator", "SoftCredential", "Mutation", "CONFORMING",
           "UP", "UV", "BE", "BS", "AT", "b64u", "unb64u", "replace"]
