"""Adapter for the NotesVault transfer target (py_webauthn + Flask cookie session).

It shows what porting PAWS to a new application involves: map each
lifecycle operation to the target's endpoint and normalise its JSON into the
canonical shapes the checks read ({"credentials": [{"id", "name"}]},
{"accounts": [{"id", "number"}]}, {"user": {"username", ...}}).
Notes play the role of the protected per-user objects ("accounts").
"""
from __future__ import annotations

from .base import TargetAdapter, Unsupported

SUFFIX = "@lab.test"


class NotesVaultAdapter(TargetAdapter):
    name = "notesvault"

    # ceremonies: NotesVault posts the raw credential JSON (no wrapper)
    def signup_options(self, s, username, email, display_name):
        return self.call(s, "signup_options", {"email": email, "name": display_name}, transition="T1")

    def signup_verify(self, s, credential, extra=None):
        if extra:
            raise Unsupported("extra sign-up fields")
        return self.call(s, "signup_verify", credential, transition="T1")

    def login_options(self, s, username=None):
        return self.call(s, "login_options", {"email": username + SUFFIX} if username else {},
                         transition="T2")

    def login_verify(self, s, credential, username=None):
        return self.call(s, "login_verify", credential, transition="T2")

    def add_credential_verify(self, s, credential, extra=None):
        # NotesVault has no user_id field to abuse; extra fields are ignored by design
        return self.call(s, "add_credential_verify", credential, transition="T3")

    # canonical response shapes
    def me(self, s):
        r = self.call(s, "me", step="who am I")
        if r.ok and isinstance(r.data, dict) and "email" in r.data:
            email = r.data["email"]
            r.data = {"user": {"id": r.data["id"], "email": email, "role": "user",
                               "username": email[:-len(SUFFIX)] if email.endswith(SUFFIX) else email}}
        return r

    def list_credentials(self, s):
        r = self.call(s, "list_credentials")
        if r.ok:
            r.data = {"credentials": [{"id": c["credentialId"], "name": c.get("label", "")}
                                      for c in r.data.get("passkeys", [])]}
        return r

    def list_accounts(self, s):
        r = self.call(s, "list_accounts", transition="T11")
        if r.ok:
            r.data = {"accounts": [{"id": n["id"], "number": n["title"]} for n in r.data.get("notes", [])]}
        return r

    def get_account(self, s, acct_id):
        r = self.call(s, "get_account", transition="T11", acct_id=acct_id)
        if r.ok:
            n = r.data.get("note", {})
            r.data = {"account": {"id": n.get("id"), "number": n.get("title"), "body": n.get("body")}}
        return r

    def account_transactions(self, s, acct_id):
        raise Unsupported("NotesVault has no transactions")

    def rename_credential(self, s, cred_id, name):
        raise Unsupported("NotesVault cannot rename passkeys")
