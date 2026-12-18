"""Category A - WebAuthn ceremony validation (PK-01 .. PK-10).

These checks play adversary A4 (a non-conforming client): the software
authenticator deliberately breaks one rule of WebAuthn §7.1/§7.2 at a time
and the specification oracle demands that the RP rejects the response.
"""
from __future__ import annotations

from ..adapters.base import Unsupported
from ..authenticator.soft import BE, BS, UP, Mutation, unb64u
from ..harness import CeremonyFailed, HarnessUnsupported
from .base import check

EVIL_ORIGIN = "https://evil-passkeybank.example"


def options_of(resp) -> dict:
    """WebAuthn options with or without the {"publicKey": ...} wrapper."""
    d = resp.data if isinstance(resp.data, dict) else {}
    return d.get("publicKey", d)
EVIL_RP_ID = "evil-passkeybank.example"


def _signup_with(ctx, tag: str, mutation: Mutation):
    """Attempt a brand-new sign-up whose attestation carries ``mutation``."""
    ctx.require_mutation()
    w = ctx.world
    s = w.new_session("mallory", f"{tag}-signup")
    user = f"{tag.lower().replace('-', '')}{w.tag}"
    opts = ctx.adapter.signup_options(s, user, f"{user}@lab.test", "Probe")
    if not opts.ok:
        raise CeremonyFailed("sign-up options", opts)
    payload, _ = ctx.harness.make_credential(opts.data, "mallory", mutation)
    verify = ctx.adapter.signup_verify(s, payload)
    authed = verify.ok and ctx.adapter.is_authenticated(s)
    return opts, verify, authed


def _login_with(ctx, persona, mutation: Mutation, label: str):
    ctx.require_mutation()
    s = ctx.world.new_session(persona.name, label)
    opts = ctx.adapter.login_options(s, username=persona.username)
    payload = ctx.harness.get_assertion(opts.data, persona.credentials[0], mutation)
    verify = ctx.adapter.login_verify(s, payload, username=persona.username)
    authed = verify.ok and ctx.adapter.is_authenticated(s)
    return opts, verify, authed


@check("PK-01")
def pk01_registration_challenge_single_use(ctx):
    ctx.require("credentials")
    ctx.require_mutation()
    alice = ctx.persona("alice")
    before = ctx.world.credential_view(alice)
    opts = ctx.adapter.add_credential_options(alice.main)
    if not opts.ok:
        raise CeremonyFailed("add-passkey options", opts)
    # Snapshot the session *before* the ceremony completes. A replaying
    # attacker holds exactly this state - which also exposes challenges kept
    # in client-side (signed-cookie) sessions.
    snapshot = alice.main.clone("pre-ceremony-snapshot", actor="mallory")
    p1, c1 = ctx.harness.make_credential(opts.data, alice.name, device="device-2")
    v1 = ctx.adapter.add_credential_verify(alice.main, p1)
    if not v1.ok:
        raise CeremonyFailed("first registration (control)", v1)
    p2, c2 = ctx.harness.make_credential(opts.data, alice.name, device="device-3")
    v2 = ctx.adapter.add_credential_verify(snapshot, p2)
    after = ctx.world.credential_view(alice)
    reused = v2.ok
    ctx.observe("specification", reused,
                "A second credential was registered with an already-used challenge"
                if reused else "Re-used registration challenge was rejected",
                evidence=[opts, v1, v2], reuse_status=v2.status)
    ctx.observe("state", reused and c2.id in after and len(after) == len(before) + 2,
                f"Credential set grew from {len(before)} to {len(after)} using ONE challenge",
                evidence=[v2], before=len(before), after=len(after))
    # Expiry: a challenge older than the ceremony timeout must be refused.
    try:
        ttl = float(ctx.policy.get("challenge_ttl_seconds", 120))
        o3 = ctx.adapter.add_credential_options(alice.main)
        if not o3.ok:
            raise CeremonyFailed("add-passkey options", o3)
        ctx.adapter.advance_clock(ttl + 60)
        p3, _ = ctx.harness.make_credential(o3.data, alice.name, device="device-4")
        v3 = ctx.adapter.add_credential_verify(alice.main, p3)
        ctx.observe("specification", v3.ok,
                    f"Registration challenge accepted {ttl + 60:.0f}s after issue (TTL {ttl:.0f}s)"
                    if v3.ok else "Expired registration challenge was rejected",
                    evidence=[o3, v3], expired_status=v3.status)
    except Unsupported as exc:
        ctx.note(f"expiry sub-test skipped: {exc}")


@check("PK-02")
def pk02_registration_challenge_bound_to_session(ctx):
    ctx.require("credentials")
    ctx.require_mutation()
    alice = ctx.persona("alice")
    mallory = ctx.persona("mallory")
    # If only one identity exists (ablation) use a second session of the same user.
    if ctx.same(alice, mallory):
        other, _, _ = ctx.world.login(alice, label="second-session")
    else:
        other = mallory.main
    opts = ctx.adapter.add_credential_options(alice.main)          # issued to Alice's session
    payload, _ = ctx.harness.make_credential(opts.data, mallory.name, device="device-x")
    v = ctx.adapter.add_credential_verify(other, payload)          # completed elsewhere
    ctx.observe("specification", v.ok,
                f"Challenge issued to {alice.name}'s session was accepted from "
                f"{other.actor}'s session '{other.label}'" if v.ok else
                "Challenge from another session was rejected",
                evidence=[opts, v], status=v.status)
    # Differential control: the same flow inside the issuing session must work.
    own = ctx.adapter.add_credential_options(other)
    p_ok, _ = ctx.harness.make_credential(own.data, mallory.name, device="device-y")
    v_ok = ctx.adapter.add_credential_verify(other, p_ok)
    ctx.observe("differential", v.ok and v_ok.ok and v.status == v_ok.status,
                "Foreign-session and own-session challenges are treated identically"
                if v.ok else "Own-session challenge accepted, foreign one refused",
                confidence="medium", evidence=[v_ok], foreign=v.status, own=v_ok.status)


@check("PK-03")
def pk03_registration_origin(ctx):
    opts, v, authed = _signup_with(ctx, "PK-03", Mutation(origin=EVIL_ORIGIN))
    ctx.observe("specification", v.ok,
                f"Registration with clientData.origin={EVIL_ORIGIN} was accepted"
                if v.ok else "Foreign-origin registration was rejected",
                evidence=[opts, v], status=v.status, signed_in=authed)


@check("PK-04")
def pk04_registration_rp_id(ctx):
    opts, v, authed = _signup_with(ctx, "PK-04", Mutation(rp_id=EVIL_RP_ID))
    ctx.observe("specification", v.ok,
                f"Registration whose rpIdHash is for '{EVIL_RP_ID}' was accepted"
                if v.ok else "Wrong-RP-ID registration was rejected",
                evidence=[opts, v], status=v.status, signed_in=authed)


@check("PK-05")
def pk05_duplicate_credential_id(ctx):
    ctx.require("credentials")
    ctx.require_mutation()
    bob = ctx.persona("bob")
    mallory = ctx.persona("mallory")
    # Credential IDs are public: anyone can read them from sign-in options.
    probe = ctx.world.new_session("mallory", "recon")
    lo = ctx.adapter.login_options(probe, username=bob.username)
    allow = [c["id"] for c in (options_of(lo).get("allowCredentials") or [])]
    target = allow[0] if allow else bob.credentials[0].id
    ctx.note(f"victim credential ID learned from allowCredentials: {bool(allow)}")
    opts = ctx.adapter.add_credential_options(mallory.main)
    payload, _ = ctx.harness.make_credential(opts.data, mallory.name,
                                             Mutation(credential_id=unb64u(target)),
                                             device="cloned-id")
    v = ctx.adapter.add_credential_verify(mallory.main, payload)
    ctx.observe("specification", v.ok,
                "A credential ID that is already registered was accepted again"
                if v.ok else "Duplicate credential ID was rejected",
                evidence=[lo, v], status=v.status)
    if not ctx.same(bob, mallory):
        view = ctx.world.credential_view(bob)
        _, lv, _ = ctx.world.login(bob, label="victim-after")
        hijacked = target not in view or not lv.ok
        ctx.observe("state", hijacked,
                    "Victim lost the credential / can no longer sign in after the duplicate registration"
                    if hijacked else "Victim's credential and sign-in unaffected",
                    evidence=[lv], victim_still_lists_it=target in view, victim_login=lv.status)


@check("PK-06")
def pk06_authentication_challenge_single_use(ctx):
    alice = ctx.persona("alice")
    # (a) Replay a captured assertion on a brand-new session (works in both modes).
    s1, v1, payload = ctx.world.login(alice, label="original")
    if not v1.ok:
        raise CeremonyFailed("control sign-in", v1)
    s2 = ctx.world.new_session("mallory", "replay")
    r = ctx.adapter.login_verify(s2, payload, username=alice.username)
    replay_ok = r.ok and ctx.adapter.is_authenticated(s2)
    ctx.observe("specification", replay_ok,
                "Replaying a captured assertion opened a second authenticated session"
                if replay_ok else "Replayed assertion was rejected",
                evidence=[v1, r], replay_status=r.status)
    try:
        ctx.require_mutation()
        # (b) Replay together with the session state captured before sign-in
        #     (defeats challenges stored only in a client-side session).
        s3 = ctx.world.new_session("alice", "victim")
        o3 = ctx.adapter.login_options(s3, username=alice.username)
        snapshot = s3.clone("pre-sign-in-snapshot", actor="mallory")
        a3 = ctx.harness.get_assertion(o3.data, alice.credentials[0])
        v3 = ctx.adapter.login_verify(s3, a3, username=alice.username)
        if not v3.ok:
            raise CeremonyFailed("control sign-in", v3)
        r3 = ctx.adapter.login_verify(snapshot, a3, username=alice.username)
        hijack = r3.ok and ctx.adapter.is_authenticated(snapshot)
        ctx.observe("specification", hijack,
                    "Assertion replayed with the pre-sign-in session state signed in again"
                    if hijack else "Replay with pre-sign-in session state was rejected",
                    evidence=[o3, v3, r3], status=r3.status)
        # (c) Expiry
        ttl = float(ctx.policy.get("challenge_ttl_seconds", 120))
        s4 = ctx.world.new_session("alice", "late")
        o4 = ctx.adapter.login_options(s4, username=alice.username)
        ctx.adapter.advance_clock(ttl + 60)
        late = ctx.harness.get_assertion(o4.data, alice.credentials[0])
        r4 = ctx.adapter.login_verify(s4, late, username=alice.username)
        ctx.observe("specification", r4.ok,
                    f"Sign-in challenge accepted {ttl + 60:.0f}s after issue (TTL {ttl:.0f}s)"
                    if r4.ok else "Expired sign-in challenge was rejected",
                    evidence=[o4, r4], status=r4.status)
    except (Unsupported, HarnessUnsupported) as exc:
        ctx.note(f"sub-test skipped: {exc}")


@check("PK-07")
def pk07_signature_verified(ctx):
    alice = ctx.persona("alice")
    opts, v, authed = _login_with(ctx, alice, Mutation(corrupt_signature=True), "bad-signature")
    ctx.observe("specification", v.ok and authed,
                "Sign-in with an invalid signature succeeded" if v.ok else
                "Invalid signature was rejected", evidence=[opts, v], status=v.status)


@check("PK-08")
def pk08_type_and_origin_verified(ctx):
    alice = ctx.persona("alice")
    o1, v1, a1 = _login_with(ctx, alice, Mutation(ceremony_type="webauthn.create"), "wrong-type")
    ctx.observe("specification", v1.ok and a1,
                "Assertion with clientData.type=webauthn.create was accepted" if v1.ok else
                "Wrong ceremony type rejected", evidence=[o1, v1], status=v1.status)
    o2, v2, a2 = _login_with(ctx, alice, Mutation(origin=EVIL_ORIGIN), "wrong-origin")
    ctx.observe("specification", v2.ok and a2,
                f"Assertion from origin {EVIL_ORIGIN} was accepted" if v2.ok else
                "Foreign-origin assertion rejected", evidence=[o2, v2], status=v2.status)


@check("PK-09")
def pk09_user_verification_enforced(ctx):
    required = ctx.policy.get("user_verification", "preferred") == "required"
    alice = ctx.persona("alice")
    o, v, authed = _login_with(ctx, alice, Mutation(flags=UP | BE | BS), "no-uv")
    advertised = options_of(o).get("userVerification")
    ctx.observe("specification", required and v.ok and authed,
                "Assertion without the UV flag was accepted although policy requires UV"
                if v.ok else "Assertion without UV was rejected",
                evidence=[o, v], status=v.status, policy_requires_uv=required)
    ctx.observe("policy", required and advertised != "required",
                f"Options advertise userVerification='{advertised}' (policy: required)",
                confidence="medium", evidence=[o])


@check("PK-10")
def pk10_credential_belongs_to_account(ctx):
    alice = ctx.persona("alice")
    mallory = ctx.persona("mallory")
    s = ctx.world.new_session("mallory", "impersonate")
    # Mallory signs with HER OWN valid passkey but names Alice's account.
    v, _ = ctx.harness.login(ctx.world, mallory, s, mallory.credentials[0],
                             username=alice.username)
    who = ctx.adapter.whoami(s) if v.ok else None
    # Ignoring the claimed username (and signing Mallory in as herself) is safe;
    # the violation is a session for an account the credential does not belong to.
    wrong_account = (not ctx.same(alice, mallory)) and v.ok and who not in (None, mallory.username)
    ctx.observe("specification", wrong_account,
                f"{mallory.name}'s credential produced a session for '{who}'" if wrong_account else
                ("Claimed username ignored - session belongs to the credential owner" if v.ok
                 else "Credential/account mismatch was rejected"),
                evidence=[v], status=v.status, session_user=who)
    ctx.observe("state", wrong_account and who == alice.username,
                f"Victim account taken over: session is signed in as {who}" if who == alice.username
                else "Victim account not reachable with the attacker's credential", evidence=[v])
