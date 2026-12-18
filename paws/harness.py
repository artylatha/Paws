"""Authenticator harness: completes WebAuthn ceremonies for personas.

Two interchangeable implementations share this interface:

* :class:`ProtocolHarness` - the Python software authenticator talks
  directly to the RP's JSON endpoints. Fast, parallel, and able to send
  *non-conforming* responses (``mutation=``).
* :class:`paws.authenticator.browser.BrowserHarness` - drives the real front
  end with Playwright + the WebDriver/CDP virtual authenticator, proving that
  ceremonies work end to end. It cannot forge non-conforming responses.
"""
from __future__ import annotations

from .authenticator.soft import CONFORMING, Mutation, SoftwareAuthenticator


class HarnessUnsupported(Exception):
    """The current harness mode cannot perform this step (ablation / limits)."""


class CeremonyFailed(Exception):
    def __init__(self, what: str, response) -> None:
        super().__init__(f"{what} failed: HTTP {response.status} {response.data}")
        self.response = response


class ProtocolHarness:
    mode = "protocol"
    supports_mutation = True

    def __init__(self, adapter, authenticator: SoftwareAuthenticator) -> None:
        self.adapter = adapter
        self.auth = authenticator

    # ------------------------------------------------------------------ util
    def require_mutation(self) -> None:  # protocol mode can always mutate
        return None

    def make_credential(self, options: dict, owner: str, mutation: Mutation = CONFORMING,
                        device: str = "device-1"):
        return self.auth.make_credential(options, owner, mutation=mutation, device=device)

    def get_assertion(self, options: dict, cred, mutation: Mutation = CONFORMING) -> dict:
        return self.auth.get_assertion(options, cred, mutation=mutation)

    # ------------------------------------------------------------- lifecycle
    def create_account(self, world, p) -> None:
        s = world.new_session(p.name, "main")
        r = self.adapter.signup_options(s, p.username, p.email, p.display_name)
        if not r.ok:
            raise CeremonyFailed(f"sign-up options for {p.name}", r)
        payload, cred = self.make_credential(r.data, p.name)
        v = self.adapter.signup_verify(s, payload)
        if not v.ok:
            raise CeremonyFailed(f"sign-up for {p.name}", v)
        p.user_id = v.get("user", "id")
        p.credentials.append(cred)
        p.sessions["main"] = s

    def login(self, world, p, s, cred, *, username=None, mutation: Mutation = CONFORMING):
        r = self.adapter.login_options(s, username=username or p.username)
        if not r.ok:
            raise CeremonyFailed("sign-in options", r)
        payload = self.get_assertion(r.data, cred, mutation or CONFORMING)
        v = self.adapter.login_verify(s, payload, username=username or p.username)
        return v, payload

    def add_credential(self, world, p, s, *, device: str = "device-2",
                       mutation: Mutation = CONFORMING, extra: dict | None = None,
                       register_to=None):
        r = self.adapter.add_credential_options(s)
        if not r.ok:
            raise CeremonyFailed("add-passkey options", r)
        payload, cred = self.make_credential(r.data, (register_to or p).name, mutation, device)
        v = self.adapter.add_credential_verify(s, payload, extra)
        if not v.ok:
            raise CeremonyFailed("add passkey", v)
        (register_to or p).credentials.append(cred)
        return cred, v

    def reauth(self, world, p, s, cred=None):
        r = self.adapter.reauth_options(s)
        if not r.ok:
            raise CeremonyFailed("re-auth options", r)
        payload = self.get_assertion(r.data, cred or p.credentials[0])
        v = self.adapter.reauth_verify(s, payload)
        if not v.ok:
            raise CeremonyFailed("re-auth", v)
        return v

    def recover(self, world, p, s, token: str, *, extra: dict | None = None,
                owner_name: str | None = None):
        r = self.adapter.recovery_options(s, token)
        if not r.ok:
            return None, r
        payload, cred = self.make_credential(r.data, owner_name or p.name, device="recovery-device")
        v = self.adapter.recovery_verify(s, token, payload, extra)
        return cred, v

    def reset(self) -> None:
        return None

    def close(self) -> None:
        return None
