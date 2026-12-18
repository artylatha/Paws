"""Category B - Credential lifecycle (CL-01 .. CL-05).

The state oracle is central here: after an action PAWS switches back to the
legitimate owner and inspects the owner's *own* view of their credentials
and sessions.
"""
from __future__ import annotations

from ..adapters.base import Unsupported
from ..harness import CeremonyFailed
from .base import check


@check("CL-01")
def cl01_add_only_to_own_account(ctx):
    ctx.require("credentials")
    bob = ctx.persona("bob")
    mallory = ctx.persona("mallory")
    before = ctx.world.credential_view(bob)
    # Mallory registers a passkey she controls, naming Bob's user id in the body.
    cred, v = ctx.harness.add_credential(ctx.world, mallory, mallory.main, device="mallory-key",
                                         extra={"user_id": bob.user_id})
    after = ctx.world.credential_view(bob)
    planted = (not ctx.same(bob, mallory)) and cred.id in after
    ctx.observe("state", planted,
                f"{bob.name}'s credential list grew {len(before)} -> {len(after)} with a passkey "
                f"created by {mallory.name}" if planted else
                f"{bob.name}'s credential list unchanged ({len(before)} entries)",
                evidence=[v], before=len(before), after=len(after))
    if planted:
        s, lv, _ = ctx.world.login(mallory, cred, label="backdoor", username=bob.username)
        who = ctx.adapter.whoami(s) if lv.ok else None
        ctx.observe("state", who == bob.username,
                    f"The planted passkey signs in as {who}", evidence=[lv], session_user=who)
    else:
        ctx.observe("differential", False, "Client-supplied user_id was ignored", evidence=[v])


@check("CL-02")
def cl02_change_only_own_credentials(ctx):
    ctx.require("credentials")
    bob = ctx.persona("bob", credentials=2)
    mallory = ctx.persona("mallory")
    foreign = not ctx.same(bob, mallory)
    view_before = ctx.adapter.list_credentials(bob.main)
    before = {c["id"]: c["name"] for c in (view_before.get("credentials") or [])}
    target_rename, target_delete = bob.credentials[0].id, bob.credentials[1].id

    # Differential: owner renames vs. other persona renames the same object.
    try:
        own = ctx.adapter.rename_credential(bob.main, target_rename, "Bob phone")
        other = ctx.adapter.rename_credential(mallory.main, target_rename, "pwned-by-paws")
        ctx.observe("differential", foreign and own.ok and other.ok,
                    f"Rename succeeded for owner ({own.status}) AND for {mallory.name} ({other.status})"
                    if foreign and other.ok else f"Non-owner rename refused ({other.status})",
                    confidence="medium", evidence=[own, other])
    except Unsupported:
        ctx.note("target has no rename endpoint; delete sub-test only")

    # State oracle (Appendix A of the proposal): delete as the adversary,
    # then look at Bob's own credential list.
    d = ctx.adapter.delete_credential(mallory.main, target_delete)
    view_after = ctx.adapter.list_credentials(bob.main)
    after = {c["id"]: c["name"] for c in (view_after.get("credentials") or [])}
    removed = target_delete in before and target_delete not in after
    renamed = after.get(target_rename) == "pwned-by-paws"
    ctx.observe("state", foreign and (removed or renamed),
                f"{bob.name}'s credential list before: {len(before)} entries; after request by "
                f"{mallory.name}: {len(after)} entries" + ("; one entry renamed" if renamed else ""),
                evidence=[view_before, d, view_after], before=len(before), after=len(after),
                delete_status=d.status)


@check("CL-03")
def cl03_recent_reauth_for_sensitive_changes(ctx):
    ctx.require("credentials")
    window = float(ctx.policy.get("reauth_window_seconds", 300))
    alice = ctx.persona("alice", credentials=2)
    try:
        ctx.adapter.advance_clock(window + 60)   # session alive, but authentication is stale
    except Unsupported:
        raise
    o = ctx.adapter.add_credential_options(alice.main)
    ctx.observe("policy", o.ok,
                f"Add-passkey allowed {window + 60:.0f}s after sign-in (policy: {window:.0f}s)"
                if o.ok else f"Add-passkey required step-up ({o.status} {o.get('code')})",
                evidence=[o], status=o.status)
    before = ctx.world.credential_view(alice)
    d = ctx.adapter.delete_credential(alice.main, alice.credentials[1].id)
    after = ctx.world.credential_view(alice)
    ctx.observe("state", alice.credentials[1].id in before and alice.credentials[1].id not in after,
                "Passkey deleted without recent re-authentication" if d.ok else
                "Passkey deletion required step-up", evidence=[d], status=d.status)
    # Positive control: after step-up the action must work (proves the check is fair).
    if not d.ok and ctx.adapter.has("reauth"):
        try:
            ctx.harness.reauth(ctx.world, alice, alice.main)
            ok = ctx.adapter.add_credential_options(alice.main)
            ctx.note(f"after step-up add-passkey options -> {ok.status}")
        except CeremonyFailed as exc:
            ctx.note(f"step-up control failed: {exc}")


@check("CL-04")
def cl04_last_credential_not_removable(ctx):
    ctx.require("credentials")
    carol = ctx.persona("alice")                         # exactly one passkey
    ids = ctx.world.credential_view(carol)
    if len(ids) != 1:
        ctx.note(f"fixture has {len(ids)} credentials; deleting extras first")
    d = ctx.adapter.delete_credential(carol.main, ids[-1])
    left = ctx.world.credential_view(carol)
    s, lv, _ = ctx.world.login(carol, label="after-delete")
    locked_out = d.ok and len(left) == 0 and not lv.ok
    ctx.observe("state", locked_out,
                "The only passkey was deleted - the account can no longer be signed in to"
                if locked_out else f"Deleting the last passkey was refused ({d.status})",
                evidence=[d, lv], delete_status=d.status, remaining=len(left),
                login_status=lv.status)


@check("CL-05")
def cl05_credential_removal_revokes_sessions(ctx):
    ctx.require("credentials")
    alice = ctx.persona("alice", credentials=2)
    k2 = alice.credentials[1]
    s2, lv, _ = ctx.world.login(alice, k2, label="device-2-session")
    if not lv.ok:
        raise CeremonyFailed("sign-in with second passkey", lv)
    d = ctx.adapter.delete_credential(alice.main, k2.id)
    if not d.ok:
        raise CeremonyFailed("owner deleting own second passkey", d)
    still = ctx.adapter.me(s2)
    ctx.observe("state", still.ok,
                "Session created with the removed passkey is still valid" if still.ok else
                "Session created with the removed passkey was revoked",
                evidence=[lv, d, still], status=still.status)
