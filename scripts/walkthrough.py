"""Narrated, step-by-step walkthrough of ONE PAWS check - for demos and viva.

    python scripts/walkthrough.py                       # CL-02 against :8080
    python scripts/walkthrough.py --story pk07          # forged-signature login
    python scripts/walkthrough.py --story se02          # logout that doesn't log out
    python scripts/walkthrough.py --base-url http://localhost:8081

It drives the very same PAWS components (software authenticator, personas,
adapter) but pauses and explains every request - the "Figure 2" story from
"PAWS explained simply": create the characters, give them fake passkeys,
keep a notebook, mix them up on purpose, check from the owner's side.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from paws.adapters import load_adapter  # noqa: E402
from paws.authenticator.soft import Mutation, SoftwareAuthenticator  # noqa: E402
from paws.harness import ProtocolHarness  # noqa: E402
from paws.http import EvidenceLog, Transport  # noqa: E402
from paws.personas import World  # noqa: E402
from paws.runner import load_profile  # noqa: E402

B, G, R, Y, D, X = "\033[1m", "\033[32m", "\033[31m", "\033[33m", "\033[90m", "\033[0m"
PAUSE = True


def step(n, title, text=""):
    print(f"\n{B}Step {n}. {title}{X}")
    if text:
        print(f"{D}{text}{X}")
    if PAUSE:
        input(f"{D}   [Enter]{X}")


def show(resp, label):
    colour = G if resp.ok else Y
    print(f"   {label}: {colour}{resp.exchange.method} {resp.exchange.path} -> HTTP {resp.status}{X}")


def setup(base_url):
    profile = load_profile(Path(__file__).resolve().parents[1] / "targets" / "passkeybank.yaml", base_url)
    t = Transport(profile["base_url"], profile["safety"]["allow_hosts"], EvidenceLog())
    adapter = load_adapter(profile, t)
    harness = ProtocolHarness(adapter, SoftwareAuthenticator(profile["origin"], profile["rp_id"]))
    adapter.reset()
    return adapter, harness, World(adapter, harness, tag="demo")


def story_cl02(adapter, harness, world):
    step(1, "Create the characters",
         "PAWS signs up Bob (an ordinary customer) and Mallory (a normal account that misbehaves).")
    bob = world.persona("bob")
    mallory = world.persona("mallory")
    print(f"   created {bob.username} and {mallory.username}")
    step(2, "Give each one a fake passkey",
         "The software authenticator creates a real P-256 key pair per passkey. Bob gets a second one\n"
         "for his 'laptop' so that deleting one would not lock him out.")
    harness.add_credential(world, bob, bob.main, device="laptop")
    print(f"   Bob's passkeys (PAWS' notebook): {[c.id[:10] + '...' for c in bob.credentials]}")
    step(3, "Keep a notebook - look at Bob's credentials FROM BOB'S OWN SESSION")
    before = adapter.list_credentials(bob.main)
    show(before, "Bob lists his passkeys")
    print(f"   Bob sees {len(before.get('credentials'))} passkeys")
    step(4, "Mix them up on purpose",
         "Logged in as Mallory, PAWS asks the server to delete Bob's laptop passkey.")
    target = bob.credentials[1].id
    d = adapter.delete_credential(mallory.main, target)
    show(d, "Mallory deletes Bob's passkey")
    step(5, "Check from the owner's side (STATE ORACLE)",
         "Switch back to Bob. Is his passkey still there? The answer decides PASS or FAIL - not the\n"
         "status code of Mallory's request.")
    after = adapter.list_credentials(bob.main)
    show(after, "Bob lists his passkeys again")
    n0, n1 = len(before.get("credentials")), len(after.get("credentials"))
    if n1 < n0:
        print(f"\n   {R}{B}FAIL - CL-02{X}{R}: Bob's credential list before: {n0}; after Mallory's request: {n1}."
              f"\n   The website let the wrong person delete a passkey.{X}")
        print("   Fix: load the credential by ID AND the authenticated user's ID; return 404 otherwise.")
    else:
        print(f"\n   {G}{B}PASS - CL-02{X}{G}: Bob still has {n1} passkeys; the server refused Mallory.{X}")


def story_pk07(adapter, harness, world):
    step(1, "Create Alice and her passkey")
    alice = world.persona("alice")
    step(2, "Mallory knows Alice's username - and credential IDs are public",
         "Sign-in options for 'alice' reveal her credential ID (allowCredentials).")
    s = world.new_session("mallory", "forgery")
    o = adapter.login_options(s, username=alice.username)
    show(o, "Mallory asks for Alice's sign-in options")
    step(3, "Forge the assertion",
         "PAWS produces an assertion for Alice's credential but corrupts the signature - exactly what\n"
         "someone WITHOUT Alice's private key could send (adversary A4, a non-conforming client).")
    forged = harness.get_assertion(o.data, alice.credentials[0], Mutation(corrupt_signature=True))
    v = adapter.login_verify(s, forged, username=alice.username)
    show(v, "Mallory submits the forged assertion")
    step(4, "SPECIFICATION ORACLE: WebAuthn §7.2 step 21 says this MUST be rejected")
    me = adapter.me(s)
    if me.ok:
        print(f"\n   {R}{B}FAIL - PK-07{X}{R}: signed in as {me.get('user', 'username')} with a bad signature.{X}")
    else:
        print(f"\n   {G}{B}PASS - PK-07{X}{G}: the forged assertion was rejected ({v.get('step')}).{X}")


def story_se02(adapter, harness, world):
    step(1, "Alice signs in on a shared computer")
    alice = world.persona("alice")
    s, v, _ = world.login(alice, label="shared-pc")
    show(v, "Alice signs in with her passkey")
    step(2, "Someone copies her session cookie (stale session holder, adversary A3)")
    stolen = s.clone("stolen", actor="mallory")
    step(3, "Alice presses 'Log out'")
    show(adapter.logout(s), "Alice logs out")
    step(4, "STATE ORACLE: does the copied cookie still work?")
    r = adapter.me(stolen)
    show(r, "Copied cookie calls /api/me")
    if r.ok:
        print(f"\n   {R}{B}FAIL - SE-02{X}{R}: logout only cleared the browser cookie; the server session lives on.{X}")
    else:
        print(f"\n   {G}{B}PASS - SE-02{X}{G}: the server revoked the session on logout.{X}")


def main() -> None:
    global PAUSE
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://localhost:8080")
    ap.add_argument("--story", default="cl02", choices=["cl02", "pk07", "se02"])
    ap.add_argument("--no-pause", action="store_true")
    a = ap.parse_args()
    PAUSE = not a.no_pause
    adapter, harness, world = setup(a.base_url)
    {"cl02": story_cl02, "pk07": story_pk07, "se02": story_se02}[a.story](adapter, harness, world)


if __name__ == "__main__":
    main()
