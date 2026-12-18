"""Relying-party verification for PasskeyBank.

This follows the verification procedures in WebAuthn Level 3
section 7.1 (registering a new credential) and 7.2 (verifying an
authentication assertion). It is written by hand, rather than delegated to a
library, so that each verification step can be switched off by exactly one
feature flag. That is what turns the testbed into a labelled benchmark.

Supported algorithms: ES256 (-7), RS256 (-257) and EdDSA (-8), which covers
Chrome's virtual authenticator, Windows Hello, Apple and Android passkeys.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
from dataclasses import dataclass

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40
FLAG_ED = 0x80

SUPPORTED_ALGS = (-7, -257, -8)


class VerificationError(Exception):
    """Raised when a ceremony response fails a verification step."""

    def __init__(self, step: str, message: str) -> None:
        super().__init__(f"{step}: {message}")
        self.step = step
        self.message = message


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(data: str) -> bytes:
    if not isinstance(data, str):
        raise VerificationError("decode", "expected base64url string")
    pad = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + pad)
    except Exception as exc:  # noqa: BLE001
        raise VerificationError("decode", f"bad base64url: {exc}") from exc


@dataclass
class AuthData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    aaguid: bytes | None = None
    credential_id: bytes | None = None
    cose_key: dict | None = None
    cose_key_bytes: bytes | None = None

    @property
    def up(self) -> bool:
        return bool(self.flags & FLAG_UP)

    @property
    def uv(self) -> bool:
        return bool(self.flags & FLAG_UV)

    @property
    def be(self) -> bool:
        return bool(self.flags & FLAG_BE)


def parse_auth_data(raw: bytes) -> AuthData:
    if len(raw) < 37:
        raise VerificationError("authData", "too short")
    ad = AuthData(rp_id_hash=raw[:32], flags=raw[32],
                  sign_count=int.from_bytes(raw[33:37], "big"))
    if ad.flags & FLAG_AT:
        if len(raw) < 55:
            raise VerificationError("authData", "attested credential data truncated")
        ad.aaguid = raw[37:53]
        cred_len = int.from_bytes(raw[53:55], "big")
        ad.credential_id = raw[55:55 + cred_len]
        rest = raw[55 + cred_len:]
        stream = io.BytesIO(rest)
        try:
            ad.cose_key = cbor2.CBORDecoder(stream).decode()
        except Exception as exc:  # noqa: BLE001
            raise VerificationError("authData", f"bad COSE key: {exc}") from exc
        ad.cose_key_bytes = rest[: stream.tell()]
    return ad


def load_public_key(cose: dict):
    kty, alg = cose.get(1), cose.get(3)
    if alg not in SUPPORTED_ALGS:
        raise VerificationError("alg", f"unsupported algorithm {alg}")
    if kty == 2 and alg == -7:  # EC2 / P-256
        if cose.get(-1) != 1:
            raise VerificationError("alg", "only P-256 supported for ES256")
        x = int.from_bytes(cose[-2], "big")
        y = int.from_bytes(cose[-3], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    if kty == 3 and alg == -257:  # RSA
        n = int.from_bytes(cose[-1], "big")
        e = int.from_bytes(cose[-2], "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == 1 and alg == -8:  # OKP / Ed25519
        return ed25519.Ed25519PublicKey.from_public_bytes(cose[-2])
    raise VerificationError("alg", f"key type {kty} does not match alg {alg}")


def verify_signature(cose: dict, signature: bytes, data: bytes) -> None:
    key = load_public_key(cose)
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(signature, data)
    except InvalidSignature as exc:
        raise VerificationError("signature", "assertion signature is invalid") from exc


def parse_client_data(b64: str) -> tuple[dict, bytes]:
    raw = b64url_decode(b64)
    try:
        return json.loads(raw.decode("utf-8")), raw
    except Exception as exc:  # noqa: BLE001
        raise VerificationError("clientDataJSON", f"not JSON: {exc}") from exc


@dataclass
class RPConfig:
    rp_id: str
    rp_name: str
    allowed_origins: tuple[str, ...]
    user_verification: str = "required"

    @property
    def rp_id_hash(self) -> bytes:
        return hashlib.sha256(self.rp_id.encode()).digest()


@dataclass
class RegistrationResult:
    credential_id: str
    cose_key_bytes: bytes
    alg: int
    sign_count: int
    backup_eligible: bool
    client_challenge: str


def verify_registration(cfg: RPConfig, flags: frozenset[str], credential: dict,
                        expected_challenge: str | None) -> RegistrationResult:
    """WebAuthn §7.1. ``expected_challenge`` is None only when the caller has
    already resolved the challenge some other way (see PK-02)."""
    resp = credential.get("response") or {}
    client_data, _ = parse_client_data(resp.get("clientDataJSON", ""))

    # §7.1 step 7: type
    if client_data.get("type") != "webauthn.create":
        raise VerificationError("type", "clientData.type must be webauthn.create")
    # §7.1 step 8: challenge
    if expected_challenge is not None and client_data.get("challenge") != expected_challenge:
        raise VerificationError("challenge", "challenge mismatch")
    # §7.1 step 9: origin                                         [PK-03]
    if "PK-03" not in flags and client_data.get("origin") not in cfg.allowed_origins:
        raise VerificationError("origin", f"origin {client_data.get('origin')!r} not allowed")

    try:
        att = cbor2.loads(b64url_decode(resp.get("attestationObject", "")))
    except VerificationError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise VerificationError("attestationObject", f"bad CBOR: {exc}") from exc
    if not isinstance(att, dict) or "authData" not in att:
        raise VerificationError("attestationObject", "missing authData")
    ad = parse_auth_data(att["authData"])

    # §7.1 step 13: rpIdHash                                        [PK-04]
    if "PK-04" not in flags and ad.rp_id_hash != cfg.rp_id_hash:
        raise VerificationError("rpIdHash", "RP ID hash mismatch")
    # §7.1 step 14: user present
    if not ad.up:
        raise VerificationError("flags", "user presence flag not set")
    # §7.1 step 15: user verified when required                    [PK-09]
    if cfg.user_verification == "required" and "PK-09" not in flags and not ad.uv:
        raise VerificationError("flags", "user verification required but UV flag not set")
    if ad.credential_id is None or ad.cose_key is None:
        raise VerificationError("authData", "no attested credential data")
    alg = ad.cose_key.get(3)
    load_public_key(ad.cose_key)  # validates alg / key shape

    # The credential ID in authData must match the id the client reported.
    if b64url_encode(ad.credential_id) != credential.get("id"):
        raise VerificationError("id", "credential id does not match authData")

    # Attestation: PasskeyBank requests attestation "none" (as most consumer
    # RPs do), so the attestation statement is not evaluated.
    return RegistrationResult(
        credential_id=b64url_encode(ad.credential_id),
        cose_key_bytes=ad.cose_key_bytes or cbor2.dumps(ad.cose_key),
        alg=alg,
        sign_count=ad.sign_count,
        backup_eligible=ad.be,
        client_challenge=client_data.get("challenge", ""),
    )


def verify_assertion(cfg: RPConfig, flags: frozenset[str], credential: dict,
                     expected_challenge: str | None, cose_key_bytes: bytes,
                     stored_sign_count: int) -> tuple[int, dict]:
    """WebAuthn §7.2. Returns (new_sign_count, client_data)."""
    resp = credential.get("response") or {}
    client_data, client_data_raw = parse_client_data(resp.get("clientDataJSON", ""))

    # §7.2 step 11/13: type and origin                             [PK-08]
    if "PK-08" not in flags:
        if client_data.get("type") != "webauthn.get":
            raise VerificationError("type", "clientData.type must be webauthn.get")
        if client_data.get("origin") not in cfg.allowed_origins:
            raise VerificationError("origin", f"origin {client_data.get('origin')!r} not allowed")
    # §7.2 step 12: challenge
    if expected_challenge is not None and client_data.get("challenge") != expected_challenge:
        raise VerificationError("challenge", "challenge mismatch")

    auth_data_raw = b64url_decode(resp.get("authenticatorData", ""))
    ad = parse_auth_data(auth_data_raw)
    # §7.2 step 15: rpIdHash (always enforced)
    if ad.rp_id_hash != cfg.rp_id_hash:
        raise VerificationError("rpIdHash", "RP ID hash mismatch")
    # §7.2 step 16: UP
    if not ad.up:
        raise VerificationError("flags", "user presence flag not set")
    # §7.2 step 17: UV                                             [PK-09]
    if cfg.user_verification == "required" and "PK-09" not in flags and not ad.uv:
        raise VerificationError("flags", "user verification required but UV flag not set")

    # §7.2 step 21: signature over authData || SHA-256(clientDataJSON)  [PK-07]
    if "PK-07" not in flags:
        signature = b64url_decode(resp.get("signature", ""))
        signed = auth_data_raw + hashlib.sha256(client_data_raw).digest()
        verify_signature(cbor2.loads(cose_key_bytes), signature, signed)

    # §7.2 step 22: signature counter. Synced passkeys report 0, in which case
    # the counter carries no information and is skipped.
    if ad.sign_count != 0 or stored_sign_count != 0:
        if ad.sign_count <= stored_sign_count:
            raise VerificationError("signCount", "signature counter did not increase (possible clone)")
    return ad.sign_count, client_data
