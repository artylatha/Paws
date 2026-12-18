"""Category E - Account recovery (RC-01 .. RC-04).

PAWS reads recovery e-mails from the lab mailbox hook (a MailHog-style
inbox), exactly as a user would read their own inbox.
"""
from __future__ import annotations

import math
import re
import secrets

from ..harness import CeremonyFailed, HarnessUnsupported
from .base import check


def _latest_token(ctx, email: str) -> str | None:
    msgs = ctx.adapter.mailbox(email)
    if not msgs:
        return None
    m = msgs[-1]
    if m.get("token"):
        return m["token"]
    found = re.search(r"token=([A-Za-z0-9_\-]+)", m.get("body", ""))
    return found.group(1) if found else None


def estimate_entropy_bits(token: str) -> float:
    """Conservative upper bound from length x alphabet size."""
    if re.fullmatch(r"[0-9]+", token):
        alphabet = 10
    elif re.fullmatch(r"[0-9a-f]+", token) or re.fullmatch(r"[0-9A-F]+", token):
        alphabet = 16
    elif re.fullmatch(r"[A-Za-z0-9_\-]+", token):
        alphabet = 64
    else:
        alphabet = max(len(set(token)), 2)
    return len(token) * math.log2(alphabet)


def common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def _request_token(ctx, persona) -> tuple[str, object]:
    s = ctx.world.new_session("anonymous", "recovery-request")
    r = ctx.adapter.recovery_start(s, persona.email)
    token = _latest_token(ctx, persona.email)
    if token is None:
        raise CeremonyFailed(f"no recovery e-mail for {persona.name}", r)
    return token, r


@check("RC-01")
def rc01_tokens_unpredictable_short_lived(ctx):
    ctx.require("recovery")
    mallory = ctx.persona("mallory")
    t1, r1 = _request_token(ctx, mallory)
    ctx.adapter.advance_clock(1)
    t2, r2 = _request_token(ctx, mallory)
    bits = min(estimate_entropy_bits(t1), estimate_entropy_bits(t2))
    need = float(ctx.policy.get("recovery_token_min_entropy_bits", 112))
    prefix = common_prefix(t1, t2)
    weak = bits < need
    patterned = prefix >= max(4, len(t1) // 2)
    ctx.observe("policy", weak or patterned,
                f"Recovery tokens carry <= {bits:.0f} bits (need {need:.0f})" +
                (f"; consecutive tokens share a {prefix}-char prefix" if patterned else "")
                if weak or patterned else f"Tokens carry ~{bits:.0f} bits, no shared structure",
                evidence=[r1, r2], token_length=len(t1), entropy_bits=round(bits, 1),
                shared_prefix=prefix)
    ttl = float(ctx.policy.get("recovery_token_ttl_seconds", 900))
    t3, _ = _request_token(ctx, mallory)
    ctx.adapter.advance_clock(ttl + 120)
    s = ctx.world.new_session("mallory", "late-recovery")
    late = ctx.adapter.recovery_options(s, t3)
    ctx.observe("state", late.ok,
                f"Recovery token still accepted {(ttl + 120) / 60:.0f} min after issue "
                f"(policy {ttl / 60:.0f} min)" if late.ok else "Expired recovery token rejected",
                evidence=[late], status=late.status)


@check("RC-02")
def rc02_tokens_single_use(ctx):
    ctx.require("recovery")
    alice = ctx.persona("alice")
    token, _ = _request_token(ctx, alice)
    s1 = ctx.world.new_session("alice", "recovery-1")
    _, v1 = ctx.harness.recover(ctx.world, alice, s1, token)
    if v1 is None or not v1.ok:
        raise CeremonyFailed("legitimate recovery (control)", v1)
    s2 = ctx.world.new_session("mallory", "recovery-reuse")
    cred2, v2 = ctx.harness.recover(ctx.world, alice, s2, token, owner_name="mallory")
    reused = v2 is not None and v2.ok
    ctx.observe("state", reused,
                "Already-used recovery token bound a second passkey" if reused else
                f"Re-used recovery token rejected ({v2.status if v2 else 'n/a'})",
                evidence=[v1, v2])


@check("RC-03")
def rc03_no_account_enumeration(ctx):
    ctx.require("recovery")
    alice = ctx.persona("alice")
    s = ctx.world.new_session("anonymous", "enumeration")
    ghost = f"nobody-{secrets.token_hex(4)}@lab.test"
    known = ctx.adapter.recovery_start(s, alice.email)
    unknown = ctx.adapter.recovery_start(s, ghost)

    def norm(r):
        txt = str(r.data).replace(alice.email, "<email>").replace(ghost, "<email>")
        return r.status, txt
    differ = norm(known) != norm(unknown)
    ctx.observe("differential", differ,
                f"Known address -> {known.status}, unknown -> {unknown.status}: responses differ"
                if differ else "Identical response for known and unknown addresses",
                evidence=[known, unknown])


@check("RC-04")
def rc04_recovery_bound_to_token_and_revokes(ctx):
    ctx.require("recovery")
    bob = ctx.persona("bob")
    mallory = ctx.persona("mallory")
    # (a) Mallory uses HER valid token but names Bob's account.
    if ctx.same(bob, mallory):
        ctx.note("binding sub-test needs two identities")
    else:
        try:
            _rc04_binding(ctx, bob, mallory)
        except HarnessUnsupported as exc:
            ctx.note(f"binding sub-test not executable: {exc}")
    _rc04_revocation(ctx)


def _rc04_binding(ctx, bob, mallory):
    token, _ = _request_token(ctx, mallory)
    s = ctx.world.new_session("mallory", "recovery-takeover")
    cred, v = ctx.harness.recover(ctx.world, mallory, s, token,
                                  extra={"username": bob.username}, owner_name="mallory")
    who = ctx.adapter.whoami(s) if v is not None and v.ok else None
    in_bob = cred is not None and cred.id in ctx.world.credential_view(bob)
    ctx.observe("state", in_bob or who == bob.username,
                f"Mallory's recovery token bound a passkey to {bob.name}'s account "
                f"(session user: {who})" if in_bob or who == bob.username else
                "Recovery bound the passkey only to the token owner",
                evidence=[v], session_user=who, planted_in_victim=in_bob)


def _rc04_revocation(ctx):
    # (b) Legitimate recovery must revoke the user's existing sessions.
    alice = ctx.persona("alice")
    old = alice.main
    token, _ = _request_token(ctx, alice)
    s = ctx.world.new_session("alice", "recovery-legit")
    _, v = ctx.harness.recover(ctx.world, alice, s, token)
    if v is None or not v.ok:
        raise CeremonyFailed("legitimate recovery", v)
    still = ctx.adapter.me(old)
    ctx.observe("state", still.ok,
                "Pre-recovery session still valid after recovery" if still.ok else
                "Recovery revoked existing sessions", evidence=[v, still])
