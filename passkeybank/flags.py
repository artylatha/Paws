"""PasskeyBank feature flags.

Each flag switches ON exactly one seeded weakness. With every flag OFF the
application is the *secure baseline* (negative control).

The flag identifiers deliberately reuse the PAWS check IDs so that the
ground truth is trivially traceable: flag ``CL-02`` seeds the weakness that
check ``CL-02`` is designed to find.

IMPORTANT (validity): the scanner never reads this module or any endpoint
that reveals which flags are active. Only the evaluation harness knows the
ground truth.
"""
from __future__ import annotations

import os
from typing import Iterable

# flag id -> (what the secure code does, what the vulnerable code does)
FLAGS: dict[str, tuple[str, str]] = {
    # ---------------- A. WebAuthn ceremony validation ----------------
    "PK-01": ("Registration challenges are consumed on use and expire after 120 s",
              "Registration challenges are never marked used and never expire"),
    "PK-02": ("Registration challenge is looked up in the requesting session",
              "Registration challenge is looked up globally, from any session"),
    "PK-03": ("clientData.origin is checked against allowed origins at registration",
              "Registration skips the origin check"),
    "PK-04": ("authData.rpIdHash is compared with SHA-256(RP ID) at registration",
              "Registration skips the RP ID hash check"),
    "PK-05": ("A credential ID that already exists is refused",
              "Existing credential row is overwritten (upsert) by the new registrant"),
    "PK-06": ("Authentication challenges are single-use and expire after 120 s",
              "Authentication challenges can be reused and never expire"),
    "PK-07": ("Assertion signature is verified with the stored public key",
              "Assertion signature is not verified"),
    "PK-08": ("clientData.type == webauthn.get and origin are verified at sign-in",
              "Sign-in skips the ceremony-type and origin checks"),
    "PK-09": ("UV flag is required (RP policy userVerification=required)",
              "UV flag is ignored"),
    "PK-10": ("The credential must belong to the account being signed in",
              "Sign-in trusts the 'username' field in the request body"),
    # ---------------- B. Credential lifecycle ----------------
    "CL-01": ("New credentials are always bound to the session user",
              "Add-credential honours a 'user_id' field supplied by the client"),
    "CL-02": ("Credential delete/rename looks up by credential ID AND owner",
              "Credential delete/rename looks up by credential ID only"),
    "CL-03": ("Adding/deleting credentials needs auth within the last 5 minutes",
              "No recent re-authentication required"),
    "CL-04": ("Deleting the last remaining credential is refused (409)",
              "Last credential can be deleted, locking the user out"),
    "CL-05": ("Deleting a credential revokes sessions created with it",
              "Sessions created with a deleted credential stay valid"),
    # ---------------- C. API authorization ----------------
    "AZ-01": ("GET /api/accounts/{id} only returns the caller's own account",
              "GET /api/accounts/{id} returns any account (BOLA)"),
    "AZ-02": ("/api/admin/* requires role=admin",
              "/api/admin/* only requires a logged-in user (BFLA)"),
    "AZ-03": ("Every /api endpoint except public ones requires a session",
              "GET /api/accounts/{id}/transactions works without a session"),
    "AZ-04": ("PATCH /api/me only accepts allow-listed fields",
              "PATCH /api/me mass-assigns 'role'"),
    # ---------------- D. Session management ----------------
    "SE-01": ("A brand-new session ID is issued after passkey sign-in",
              "The pre-login session ID is kept (session fixation)"),
    "SE-02": ("Logout revokes the session on the server",
              "Logout only clears the cookie in the browser"),
    "SE-03": ("Session cookie has Secure, HttpOnly and SameSite=Lax",
              "Session cookie has no security attributes"),
    "SE-04": ("Idle (15 min) and absolute (8 h) timeouts are enforced",
              "Sessions never time out"),
    # ---------------- E. Account recovery ----------------
    "RC-01": ("Recovery tokens are 256-bit random and live 15 minutes",
              "Recovery tokens are derived from user id + clock and live 7 days"),
    "RC-02": ("Recovery tokens are single-use",
              "Recovery tokens can be reused"),
    "RC-03": ("Recovery start always answers 202 with the same message",
              "Recovery start says whether the e-mail exists (404 vs 202)"),
    "RC-04": ("Recovery binds the passkey to the token owner and revokes sessions",
              "Recovery trusts a 'username' field and does not revoke sessions"),
}

ALL_FLAGS = tuple(FLAGS)


def parse_flags(value: str | Iterable[str] | None) -> frozenset[str]:
    """Parse ``"CL-02,AZ-01"`` (or an iterable) into a validated set."""
    if value is None:
        return frozenset()
    items = value.split(",") if isinstance(value, str) else list(value)
    out = set()
    for raw in items:
        f = raw.strip().upper()
        if not f:
            continue
        if f == "ALL":
            out.update(ALL_FLAGS)
            continue
        if f not in FLAGS:
            raise ValueError(f"Unknown PasskeyBank flag: {raw!r}")
        out.add(f)
    return frozenset(out)


def flags_from_env() -> frozenset[str]:
    return parse_flags(os.environ.get("PASSKEYBANK_FLAGS", ""))
