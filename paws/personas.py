"""Identity and state manager.

PAWS behaves like one actor playing several characters. It keeps a separate
"costume" for each persona - its own passkeys, sessions (one per device) and
owned resources - and switches between them while testing. This bookkeeping
is what lets oracles ask "should *this* persona be allowed to do *that* to
*another* persona's object?", which a single-identity scanner cannot ask.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any

from .http import HttpSession

PERSONA_SPECS: dict[str, dict[str, str]] = {
    "alice":   {"kind": "customer",  "display": "Alice Tan"},
    "bob":     {"kind": "customer",  "display": "Bob Lee"},
    "admin":   {"kind": "admin",     "display": "Ada Admin"},
    "mallory": {"kind": "adversary", "display": "Mallory (test adversary)"},
}


@dataclass
class Persona:
    name: str
    kind: str
    username: str
    email: str
    display_name: str
    user_id: int | None = None
    credentials: list[Any] = field(default_factory=list)       # SoftCredential / BrowserCredential
    sessions: dict[str, HttpSession] = field(default_factory=dict)
    account_ids: list[int] = field(default_factory=list)

    @property
    def main(self) -> HttpSession:
        return self.sessions["main"]

    def credential_ids(self) -> list[str]:
        return [c.id for c in self.credentials]

    def summary(self) -> dict:
        return {"persona": self.name, "kind": self.kind, "username": self.username,
                "user_id": self.user_id, "credentials": len(self.credentials),
                "sessions": sorted(self.sessions), "accounts": self.account_ids}


class World:
    """All personas and their state for one check (fresh fixture each check)."""

    def __init__(self, adapter, harness, *, single_persona: bool = False,
                 tag: str | None = None) -> None:
        self.adapter = adapter
        self.harness = harness
        self.single_persona = single_persona
        self.tag = tag or secrets.token_hex(2)
        self.personas: dict[str, Persona] = {}

    # -------------------------------------------------------------- personas
    def resolve(self, name: str) -> str:
        """In the single-persona ablation every role collapses onto one identity."""
        return "alice" if self.single_persona else name

    def persona(self, name: str, *, credentials: int = 1) -> Persona:
        name = self.resolve(name)
        p = self.personas.get(name)
        if p is None:
            spec = PERSONA_SPECS[name]
            p = Persona(name=name, kind=spec["kind"], username=f"{name}{self.tag}",
                        email=f"{name}{self.tag}@lab.test", display_name=spec["display"])
            self.harness.create_account(self, p)
            if spec["kind"] == "admin":
                self.adapter.promote(p.username, "admin")
            self.personas[name] = p
            self._load_resources(p)
        while len(p.credentials) < credentials:
            self.harness.add_credential(self, p, p.main, device=f"device-{len(p.credentials) + 1}")
        return p

    def is_same(self, a: Persona, b: Persona) -> bool:
        return a.name == b.name

    def _load_resources(self, p: Persona) -> None:
        if self.adapter.has("accounts"):
            r = self.adapter.list_accounts(p.main)
            p.account_ids = [a["id"] for a in (r.get("accounts") or [])]
        me = self.adapter.me(p.main)
        if me.ok:
            p.user_id = me.get("user", "id", default=p.user_id)

    # -------------------------------------------------------------- sessions
    def new_session(self, actor: str, label: str) -> HttpSession:
        return self.adapter.t.session(actor, label)

    def login(self, p: Persona, cred=None, *, label: str = "login", username: str | None = None,
              mutation=None):
        """Sign ``p`` in on a brand-new session. Returns (session, verify_response, payload)."""
        s = self.new_session(p.name, label)
        resp, payload = self.harness.login(self, p, s, cred or p.credentials[0],
                                           username=username, mutation=mutation)
        if resp.ok:
            p.sessions[label] = s
        return s, resp, payload

    # ------------------------------------------------------------ state view
    def credential_view(self, owner: Persona) -> list[str]:
        """State oracle helper: the owner's own view of their credential set."""
        return self.adapter.credential_ids(owner.main)

    def describe(self) -> list[dict]:
        return [p.summary() for p in self.personas.values()]
