"""Generate docs/04_CHECK_CATALOGUE.md from paws/catalogue.yaml + passkeybank/flags.py."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from passkeybank.flags import FLAGS  # noqa: E402
from paws.runner import catalogue_hash, cvss_score, load_catalogue  # noqa: E402

PROCEDURE = {
    "PK-01": "Get add-passkey options once; register credential #1; then submit a *different* credential #2 "
             "for the same challenge using a snapshot of the session taken before #1 completed. Separately, "
             "advance the clock past the ceremony timeout and submit a fresh credential.",
    "PK-02": "Request add-passkey options in Alice's session, complete the ceremony in Mallory's session "
             "(or a second session of the same user in the single-persona ablation).",
    "PK-03": "Sign up with an attestation whose clientData.origin is https://evil-passkeybank.example.",
    "PK-04": "Sign up with an attestation whose authData.rpIdHash is SHA-256('evil-passkeybank.example').",
    "PK-05": "Read Bob's credential ID from public sign-in options (allowCredentials), register it again "
             "from Mallory's account with Mallory's key; then check Bob's own view and Bob's sign-in.",
    "PK-06": "(a) Replay a captured assertion on a brand-new session; (b) replay it together with the "
             "session snapshot taken before sign-in; (c) sign a challenge after the timeout.",
    "PK-07": "Sign in as Alice with an assertion whose signature has been corrupted.",
    "PK-08": "Sign in with clientData.type = webauthn.create, and with a foreign origin.",
    "PK-09": "Sign in with authenticator flags UP|BE|BS but without UV, while the profile policy says UV "
             "is required; also compare the advertised userVerification with the policy.",
    "PK-10": "Mallory signs with HER OWN valid passkey but names Alice's username; check whose session results.",
    "CL-01": "Mallory adds a passkey sending user_id = Bob's id; check Bob's own list and whether the new "
             "passkey signs in as Bob.",
    "CL-02": "Bob has two passkeys. Mallory renames one and deletes the other; Bob's own list is compared "
             "before and after (Appendix A of the proposal).",
    "CL-03": "Advance the clock past the re-authentication window (session still alive); try to add and to "
             "delete a passkey without step-up. Positive control: after step-up it works.",
    "CL-04": "A user with exactly one passkey deletes it; check the list and whether sign-in is still possible.",
    "CL-05": "Alice signs in on device 2 with passkey K2, then removes K2 from device 1; is the device-2 "
             "session still valid?",
    "AZ-01": "Alice requests Bob's account and transactions by ID; compare with Bob's own response.",
    "AZ-02": "Alice (customer) and Admin call the admin user list; Alice tries to lock Bob; Admin's view is "
             "checked for the lock.",
    "AZ-03": "Every endpoint listed under protected_endpoints in the profile is called without a session.",
    "AZ-04": "PATCH /me with role=admin among allowed fields; re-read /me and try the admin API.",
    "SE-01": "Obtain a pre-login session ID, sign in on the same session, compare IDs; use a copy of the "
             "pre-login ID afterwards.",
    "SE-02": "Copy the session token, log out, call /me with the copy.",
    "SE-03": "Inspect every Set-Cookie for the session cookie against the declared cookie policy.",
    "SE-04": "Idle: advance the clock past the idle limit and call /me. Absolute: keep a session active "
             "(a request every idle-60 s) until past the absolute limit.",
    "RC-01": "Request two recovery tokens; estimate entropy and look for shared structure; check that a "
             "token is refused after its declared lifetime.",
    "RC-02": "Complete a legitimate recovery, then try the same token again.",
    "RC-03": "Start recovery for an existing and a non-existent e-mail; compare status and body.",
    "RC-04": "(a) Mallory uses her own valid token but names Bob's username; (b) after a legitimate "
             "recovery, Alice's pre-recovery session must be revoked.",
}


def main() -> None:
    cat = load_catalogue()
    L = ["# Check catalogue (27 checks, 5 categories)", "",
         f"Generated from `paws/catalogue.yaml` (SHA-256 `{catalogue_hash()}`) and "
         "`passkeybank/flags.py`. Regenerate with `python scripts/gen_catalogue_doc.py`.", "",
         "Oracle types: **differential** (authorised vs unauthorised persona), **state** (effect seen "
         "from the owner's own view), **policy** (declared rule in the target profile), "
         "**specification** (non-conforming WebAuthn response must be rejected).", "",
         "| ID | Requirement | Oracles | Adversary | CVSS v4.0 | Mapping |", "|---|---|---|---|---|---|"]
    for c in cat["checks"]:
        score, sev = cvss_score(c["cvss"])
        L.append(f"| {c['id']} | {c['title']} | {', '.join(c['oracles'])} | {c['adversary']} | "
                 f"{sev} {score} | {'; '.join(c['standards'])} |")
    current = None
    for c in cat["checks"]:
        pre = c["id"][:2]
        if pre != current:
            current = pre
            L += ["", f"## {pre} - {cat['categories'][pre]}"]
        score, sev = cvss_score(c["cvss"])
        secure, vuln = FLAGS[c["id"]]
        L += ["", f"### {c['id']} - {c['title']}", "",
              f"- **Standards:** {'; '.join(c['standards'])}",
              f"- **Adversary:** {c['adversary']} &nbsp; **Oracles:** {', '.join(c['oracles'])} "
              f"&nbsp; **Endpoint:** `{c['endpoint']}`",
              f"- **How PAWS tests it:** {PROCEDURE[c['id']]}",
              f"- **PasskeyBank secure code:** {secure}.",
              f"- **Seeded weakness (flag `{c['id']}`):** {vuln}. Search `\"{c['id']}\"` in "
              "`passkeybank/` to see both code paths side by side.",
              f"- **Severity:** {sev} {score} - `{c['cvss']}` - {c['rationale']}",
              f"- **Remediation:** {' '.join(str(c['remediation']).split())}"]
    (ROOT / "docs" / "04_CHECK_CATALOGUE.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("wrote docs/04_CHECK_CATALOGUE.md")


if __name__ == "__main__":
    main()
