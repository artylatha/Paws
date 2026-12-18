"""Target adapters translate PAWS' abstract lifecycle operations into a
concrete application's HTTP API.

Checks never hard-code URLs: they call ``adapter.login_verify(...)`` and the
adapter maps it to the endpoint and JSON shape declared in the target
profile. Supporting a new passkey application therefore means writing a
profile (and, only if its JSON shapes differ, a small adapter subclass).

Each operation is tagged with the account-lifecycle transition it exercises
(T1..T12) so PAWS can report *workflow coverage*.
"""
from __future__ import annotations

import time
from typing import Any

from ..http import HttpSession, Response, Transport

# Account lifecycle transitions (Figure 2 of the proposal)
TRANSITIONS = {
    "T1": "Sign up (register first passkey)",
    "T2": "Sign in with passkey",
    "T3": "Add another passkey",
    "T4": "Rename passkey",
    "T5": "Remove passkey",
    "T6": "Step-up re-authentication",
    "T7": "Log out",
    "T8": "Session expiry (idle / absolute)",
    "T9": "Start account recovery",
    "T10": "Complete recovery (bind new passkey)",
    "T11": "Use protected banking API",
    "T12": "Use administrative function",
}


class Unsupported(Exception):
    """The target does not offer this capability (check becomes N/A)."""


class TargetAdapter:
    name = "generic"

    def __init__(self, profile: dict, transport: Transport) -> None:
        self.profile = profile
        self.t = transport
        self.endpoints: dict[str, str] = profile.get("endpoints", {})
        self.hooks: dict[str, str] = profile.get("lab_hooks", {}) or {}
        self.capabilities: set[str] = set(profile.get("capabilities", []))
        self.policy: dict[str, Any] = profile.get("policy", {})
        self.session_cookie: str = profile.get("session_cookie", "session")
        self.transitions_exercised: set[str] = set()
        self._fixture = transport.session("paws-fixture", "fixture")

    # ------------------------------------------------------------ plumbing
    def has(self, capability: str) -> bool:
        return capability in self.capabilities

    def require(self, capability: str) -> None:
        if capability not in self.capabilities:
            raise Unsupported(capability)

    def _ep(self, key: str, **fmt) -> tuple[str, str]:
        if key not in self.endpoints:
            raise Unsupported(f"endpoint {key}")
        method, _, path = self.endpoints[key].partition(" ")
        return method.upper(), path.format(**fmt)

    def call(self, sess: HttpSession, key: str, body: Any = None, *, transition: str | None = None,
             step: str | None = None, **fmt) -> Response:
        method, path = self._ep(key, **fmt)
        if transition:
            self.transitions_exercised.add(transition)
        return sess.request(method, path, json_body=body, step=step or key)

    # ------------------------------------------------------------ lab hooks
    def reset(self) -> None:
        if "reset" in self.hooks:
            m, _, p = self.hooks["reset"].partition(" ")
            self._fixture.request(m, p, json_body={}, step="fixture reset")

    def can_time_travel(self) -> bool:
        return "clock_advance" in self.hooks

    def advance_clock(self, seconds: float) -> None:
        """Move the target's clock forward; falls back to real waiting."""
        if self.can_time_travel():
            m, _, p = self.hooks["clock_advance"].partition(" ")
            self._fixture.request(m, p, json_body={"seconds": seconds}, step=f"clock +{seconds:.0f}s")
        else:
            limit = float(self.profile.get("max_real_wait_seconds", 0))
            if seconds > limit:
                raise Unsupported(f"needs {seconds:.0f}s of waiting and no clock hook")
            time.sleep(seconds)

    def mailbox(self, email: str) -> list[dict]:
        if "mailbox" not in self.hooks:
            raise Unsupported("mailbox hook")
        m, _, p = self.hooks["mailbox"].partition(" ")
        r = self._fixture.request(m, p.format(email=email), step="read lab mailbox")
        return (r.data or {}).get("messages", [])

    def promote(self, username: str, role: str = "admin") -> None:
        if "promote" not in self.hooks:
            raise Unsupported("promote hook")
        m, _, p = self.hooks["promote"].partition(" ")
        self._fixture.request(m, p, json_body={"username": username, "role": role},
                              step=f"fixture: make {username} {role}")

    # ---------------------------------------------------- lifecycle (abstract)
    # Subclasses implement these; the default implementations below follow
    # the PasskeyBank / common SPA JSON conventions.
    def signup_options(self, s, username, email, display_name) -> Response:
        return self.call(s, "signup_options", {"username": username, "email": email,
                                               "display_name": display_name}, transition="T1")

    def signup_verify(self, s, credential, extra=None) -> Response:
        return self.call(s, "signup_verify", dict({"credential": credential}, **(extra or {})),
                         transition="T1")

    def login_options(self, s, username=None) -> Response:
        return self.call(s, "login_options", {"username": username} if username else {},
                         transition="T2")

    def login_verify(self, s, credential, username=None) -> Response:
        b = {"credential": credential}
        if username:
            b["username"] = username
        return self.call(s, "login_verify", b, transition="T2")

    def logout(self, s) -> Response:
        return self.call(s, "logout", {}, transition="T7")

    def me(self, s) -> Response:
        return self.call(s, "me", step="who am I")

    def update_me(self, s, fields: dict) -> Response:
        return self.call(s, "update_me", fields)

    def is_authenticated(self, s) -> bool:
        return self.me(s).status == 200

    def whoami(self, s) -> str | None:
        r = self.me(s)
        return r.get("user", "username") if r.status == 200 else None

    def list_credentials(self, s) -> Response:
        return self.call(s, "list_credentials")

    def credential_ids(self, s) -> list[str]:
        r = self.list_credentials(s)
        return [c["id"] for c in (r.get("credentials") or [])] if r.ok else []

    def add_credential_options(self, s) -> Response:
        return self.call(s, "add_credential_options", {}, transition="T3")

    def add_credential_verify(self, s, credential, extra=None) -> Response:
        return self.call(s, "add_credential_verify", dict({"credential": credential}, **(extra or {})),
                         transition="T3")

    def rename_credential(self, s, cred_id, name) -> Response:
        return self.call(s, "rename_credential", {"name": name}, transition="T4", cred_id=cred_id)

    def delete_credential(self, s, cred_id) -> Response:
        return self.call(s, "delete_credential", transition="T5", cred_id=cred_id)

    def reauth_options(self, s) -> Response:
        return self.call(s, "reauth_options", {}, transition="T6")

    def reauth_verify(self, s, credential) -> Response:
        return self.call(s, "reauth_verify", {"credential": credential}, transition="T6")

    def list_accounts(self, s) -> Response:
        return self.call(s, "list_accounts", transition="T11")

    def get_account(self, s, acct_id) -> Response:
        return self.call(s, "get_account", transition="T11", acct_id=acct_id)

    def account_transactions(self, s, acct_id) -> Response:
        return self.call(s, "account_transactions", transition="T11", acct_id=acct_id)

    def transfer(self, s, src, dst, amount) -> Response:
        return self.call(s, "transfer", {"from_account": src, "to_account": dst, "amount": amount},
                         transition="T11")

    def admin_list_users(self, s) -> Response:
        return self.call(s, "admin_list_users", transition="T12")

    def admin_lock_user(self, s, uid, locked=True) -> Response:
        return self.call(s, "admin_lock_user", {"locked": locked}, transition="T12", uid=uid)

    def recovery_start(self, s, email) -> Response:
        return self.call(s, "recovery_start", {"email": email}, transition="T9")

    def recovery_options(self, s, token) -> Response:
        return self.call(s, "recovery_options", {"token": token}, transition="T10")

    def recovery_verify(self, s, token, credential, extra=None) -> Response:
        return self.call(s, "recovery_verify",
                         dict({"token": token, "credential": credential}, **(extra or {})),
                         transition="T10")

    def protected_endpoints(self) -> list[tuple[str, str]]:
        out = []
        for item in self.profile.get("protected_endpoints", []):
            m, _, p = item.partition(" ")
            out.append((m.upper(), p))
        return out

    def raw(self, s, method, path, body=None, step="") -> Response:
        return s.request(method, path, json_body=body, step=step or f"{method} {path}")
