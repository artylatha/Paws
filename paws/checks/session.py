"""Category D - Session management (SE-01 .. SE-04)."""
from __future__ import annotations

from ..harness import CeremonyFailed
from .base import check


@check("SE-01")
def se01_session_renewed_after_signin(ctx):
    alice = ctx.persona("alice")
    name = ctx.adapter.session_cookie
    s = ctx.world.new_session("alice", "fixation-probe")
    pre = ctx.adapter.login_options(s, username=alice.username)    # creates a pre-login session
    pre_sid = s.cookie(name)
    attacker_copy = s.clone("attacker-knows-pre-login-id", actor="mallory")
    v, _ = ctx.harness.login(ctx.world, alice, s, alice.credentials[0])
    if not v.ok:
        raise CeremonyFailed("sign-in", v)
    post_sid = s.cookie(name)
    ctx.observe("policy", pre_sid is not None and post_sid == pre_sid,
                "Session ID unchanged across sign-in (fixation)" if post_sid == pre_sid else
                "A new session ID was issued at sign-in", evidence=[pre, v],
                pre_login_id_present=pre_sid is not None)
    if pre_sid is not None:
        hijack = ctx.adapter.me(attacker_copy)
        ctx.observe("state", hijack.ok,
                    "The pre-login session ID is now authenticated as "
                    f"{hijack.get('user', 'username')}" if hijack.ok else
                    "The pre-login session ID is not authenticated", evidence=[hijack])


@check("SE-02")
def se02_logout_invalidates_server_session(ctx):
    alice = ctx.persona("alice")
    s, v, _ = ctx.world.login(alice, label="to-logout")
    if not v.ok:
        raise CeremonyFailed("sign-in", v)
    stale = s.clone("copied-before-logout", actor="mallory")
    out = ctx.adapter.logout(s)
    r = ctx.adapter.me(stale)
    ctx.observe("state", r.ok,
                "Session token still works after logout" if r.ok else
                "Session token rejected after logout", evidence=[out, r], status=r.status)


@check("SE-03")
def se03_cookie_attributes(ctx):
    alice = ctx.persona("alice")
    name = ctx.adapter.session_cookie
    s, v, _ = ctx.world.login(alice, label="cookie-inspect")
    want = ctx.policy.get("cookie", {"secure": True, "httponly": True, "samesite": ["Lax", "Strict"]})
    cookies = [c for c in s.history if c.name == name and not c.deleted]
    if not cookies:
        ctx.observe("policy", False, f"No '{name}' cookie observed", confidence="low")
        return
    problems = []
    for c in cookies:
        a = c.attributes
        if want.get("secure") and "secure" not in a:
            problems.append("Secure missing")
        if want.get("httponly") and "httponly" not in a:
            problems.append("HttpOnly missing")
        allowed = [x.lower() for x in want.get("samesite", [])]
        if allowed and a.get("samesite", "").lower() not in allowed:
            problems.append(f"SameSite={a.get('samesite', 'absent')}")
    problems = sorted(set(problems))
    ctx.observe("policy", bool(problems),
                f"Session cookie: {', '.join(problems)}" if problems else
                "Session cookie has Secure, HttpOnly and SameSite", evidence=[v],
                set_cookie=[c.raw.split('=')[0] + "=...; " + "; ".join(
                    k + (('=' + val) if val else '') for k, val in c.attributes.items())
                    for c in cookies])


@check("SE-04")
def se04_session_timeouts(ctx):
    alice = ctx.persona("alice")
    idle = float(ctx.policy.get("idle_timeout_seconds", 900))
    absolute = float(ctx.policy.get("absolute_timeout_seconds", 28800))
    s1, v1, _ = ctx.world.login(alice, label="idle")
    ctx.adapter.transitions_exercised.add("T8")
    ctx.adapter.advance_clock(idle + 60)
    r1 = ctx.adapter.me(s1)
    ctx.observe("policy", r1.ok,
                f"Session still valid after {idle + 60:.0f}s idle (policy {idle:.0f}s)" if r1.ok
                else "Idle timeout enforced", evidence=[v1, r1])
    s2, v2, _ = ctx.world.login(alice, label="absolute")
    step = max(60.0, idle - 60)
    elapsed, alive = 0.0, True
    while elapsed <= absolute + 60 and alive:
        ctx.adapter.advance_clock(step)
        elapsed += step
        alive = ctx.adapter.me(s2).ok
    ctx.observe("state", alive,
                f"Continuously active session still valid after {elapsed / 3600:.1f} h "
                f"(absolute limit {absolute / 3600:.1f} h)" if alive else
                f"Absolute timeout enforced (session ended after {elapsed / 3600:.1f} h)",
                evidence=[v2])
