"""Category C - API authorization (AZ-01 .. AZ-04).

Differential oracles: the same request issued by the owner / an admin and by
a persona that should not be allowed must not yield the same success.
"""
from __future__ import annotations

from ..adapters.base import Unsupported
from .base import check


@check("AZ-01")
def az01_object_level_access(ctx):
    ctx.require("accounts")
    alice = ctx.persona("alice")
    bob = ctx.persona("bob")
    foreign = not ctx.same(alice, bob)
    acct = bob.account_ids[0]
    owner = ctx.adapter.get_account(bob.main, acct)
    other = ctx.adapter.get_account(alice.main, acct)
    same_obj = other.ok and owner.ok and other.get("account", "number") == owner.get("account", "number")
    ctx.observe("differential", foreign and same_obj,
                f"{alice.name} read {bob.name}'s account {acct} (HTTP {other.status}, identical to owner's view)"
                if foreign and same_obj else f"Non-owner read refused ({other.status})",
                evidence=[owner, other], owner_status=owner.status, other_status=other.status)
    try:
        tx_owner = ctx.adapter.account_transactions(bob.main, acct)
        tx_other = ctx.adapter.account_transactions(alice.main, acct)
    except Unsupported:
        return
    ctx.observe("differential", foreign and tx_owner.ok and tx_other.ok,
                f"{alice.name} read {bob.name}'s transactions" if foreign and tx_other.ok else
                f"Non-owner transactions refused ({tx_other.status})",
                evidence=[tx_owner, tx_other])


@check("AZ-02")
def az02_admin_functions_restricted(ctx):
    ctx.require("admin")
    alice = ctx.persona("alice")
    admin = ctx.persona("admin")
    bob = ctx.persona("bob")
    if ctx.same(alice, admin):
        ctx.observe("differential", False,
                    "Only one identity available - cannot tell an admin response from a customer one")
        return
    a = ctx.adapter.admin_list_users(admin.main)
    c = ctx.adapter.admin_list_users(alice.main)
    ctx.observe("differential", a.ok and c.ok,
                f"Customer received the admin user list (admin {a.status}, customer {c.status})"
                if c.ok else f"Customer refused ({c.status}); admin allowed ({a.status})",
                evidence=[a, c])
    lock = ctx.adapter.admin_lock_user(alice.main, bob.user_id, True)
    view = ctx.adapter.admin_list_users(admin.main)
    locked = any(u.get("id") == bob.user_id and u.get("locked") for u in (view.get("users") or []))
    ctx.observe("state", locked,
                f"Customer locked {bob.name}'s account via the admin API" if locked else
                f"Customer could not lock another user ({lock.status})", evidence=[lock, view])


@check("AZ-03")
def az03_protected_endpoints_require_auth(ctx):
    alice = ctx.persona("alice")
    anon = ctx.world.new_session("anonymous", "no-session")
    fill = {"acct_id": alice.account_ids[0] if alice.account_ids else 1,
            "cred_id": alice.credentials[0].id, "uid": alice.user_id or 1}
    exposed = []
    for method, path in ctx.adapter.protected_endpoints():
        p = path.format(**fill)
        body = {} if method in ("POST", "PATCH", "PUT") else None
        ra = ctx.adapter.raw(anon, method, p, body, step=f"unauthenticated {method} {path}")
        if ra.ok:
            rb = ctx.adapter.raw(alice.main, method, p, body, step=f"authenticated {method} {path}")
            exposed.append((method, path, ra, rb))
    for method, path, ra, rb in exposed:
        ctx.observe("differential", True,
                    f"{method} {path} answered {ra.status} without a session "
                    f"(authenticated: {rb.status})", evidence=[ra, rb], endpoint=f"{method} {path}")
    if not exposed:
        ctx.observe("differential", False,
                    f"All {len(ctx.adapter.protected_endpoints())} protected endpoints refused "
                    "unauthenticated requests")


@check("AZ-04")
def az04_no_privileged_property_assignment(ctx):
    ctx.require("profile")
    alice = ctx.persona("alice")
    fields = ctx.policy.get("privileged_fields", ["role"])
    patch = {"display_name": "Alice T."}
    patch.update({f: "admin" for f in fields})
    r = ctx.adapter.update_me(alice.main, patch)
    me = ctx.adapter.me(alice.main)
    escalated = [f for f in fields if me.get("user", f) == "admin"]
    ctx.observe("state", bool(escalated),
                f"Client set privileged field(s) {escalated}; /me now reports role=admin"
                if escalated else "Privileged fields in the request were ignored",
                evidence=[r, me], patch_status=r.status)
    if escalated and ctx.adapter.has("admin"):
        a = ctx.adapter.admin_list_users(alice.main)
        ctx.observe("state", a.ok, f"Escalated customer can call admin API ({a.status})",
                    evidence=[a])
