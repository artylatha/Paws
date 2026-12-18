# PAWS - Passkey-Aware Workflow Scanner

**Detecting authentication, session and authorization weaknesses across the passkey account lifecycle.**
MSc Cybersecurity dissertation artefact - Aarthyponlatha.

Passkeys (WebAuthn/FIDO2) make the *login* phishing-proof, but registration, credential management, sessions, authorization and recovery are still ordinary application code - and that is where real deployments fail. Conventional scanners cannot complete a passkey ceremony and act as a single user. **PAWS** can do both, and judges every result with an oracle backed by evidence.

| | |
|---|---|
| ![PAWS report](docs/img/report-summary.png) | ![PasskeyBank](docs/img/passkeybank-dashboard.png) |

## What is in this repository

| Component | Folder | Role |
|---|---|---|
| **PAWS** | `paws/` | The scanner: software + browser authenticator harness, multi-persona state model, 27 checks in 5 categories, 4 oracle types, JSON/HTML/SARIF reports, CI exit codes, host allow-list |
| **PasskeyBank** | `passkeybank/` | Labelled benchmark: a small passkey bank with 27 weaknesses, each behind a feature flag; all flags off = secure baseline |
| **Evaluation** | `evaluation/` | 36 variants (secure, 27 single, 3 multi, 5 third-party blind) x repetitions; ablations; Wilson CIs; McNemar exact tests; figures |
| **ZAP baseline** | `baselines/zap/` | OWASP ZAP Automation Framework plan with injected passkey session + two-step result normaliser |
| **Transfer target** | `transfer_target/notesvault/` | Independent passkey app built on py_webauthn (RQ4) |
| **Tests** | `tests/` | 64 tests incl. the 27-variant ground-truth regression suite and browser mode |
| **Docs** | `docs/` | explanation, architecture, threat model, catalogue, run/test guides, evaluation, demo script, viva Q&A |

## Quick start (5 minutes)

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m playwright install chromium                   # optional: browser mode

python -m pytest -q                                     # 64 passed

# terminal 1 - the vulnerable bank (three weaknesses switched on)
python -m passkeybank --port 8080 --flags CL-02,AZ-01,SE-02 --show-flags

# terminal 2 - scan it
python -m paws scan --target targets/passkeybank.yaml
open results/latest/paws-report.html                    # Windows: start ..., Linux: xdg-open ...
```

Then try: `python scripts/walkthrough.py --story cl02` (narrated attack), `python scripts/demo.py` (the full viva demo), `python -m paws scan ... --mode browser --headed` (watch Chrome do it).

## The 27 checks

| Category | Checks | Example |
|---|---|---|
| PK - WebAuthn ceremony validation | PK-01 ... PK-10 | an assertion with a corrupted signature must not sign in |
| CL - Credential lifecycle | CL-01 ... CL-05 | Mallory must not be able to delete Bob's passkey |
| AZ - API authorization | AZ-01 ... AZ-04 | a customer must not read another customer's account |
| SE - Session management | SE-01 ... SE-04 | a session copied before logout must stop working |
| RC - Account recovery | RC-01 ... RC-04 | a recovery token must bind a passkey only to its own account |

Full list with standards mapping, oracles and CVSS v4.0: [`docs/04_CHECK_CATALOGUE.md`](docs/04_CHECK_CATALOGUE.md) or `python -m paws list`.

## Results

See [`results/experiment/summary.md`](results/experiment/summary.md) and [`docs/07_EVALUATION.md`](docs/07_EVALUATION.md).

| System | Precision [95% CI] | Recall [95% CI] | False positives on secure baseline | Median time / scan |
|---|---|---|---|---|
| **PAWS (full)** | 1.000 [0.93, 1.00] | **1.000** [0.93, 1.00] | 0 | 0.66 s |
| without multi-persona model | 1.000 | 0.808 | 0 | 0.57 s |
| without state oracle | 1.000 | 0.750 | 0 | 0.66 s |
| browser mode only | 1.000 | 0.635 | 0 | 22 s |

36 variants × 5 repetitions, majority vote; verdicts 100% stable. Transfer to NotesVault (py_webauthn): 6 manually confirmed findings, 0 false positives on library-verified steps. ZAP baseline: run `make zap` (Docker).

![Recall per category](results/experiment/fig_recall_by_category.png)

## Documentation map

1. [How to explain the project](docs/01_PROJECT_EXPLAINED.md) - 1-sentence, 30-second and 2-minute versions
2. [Architecture & folder structure](docs/02_ARCHITECTURE.md)
3. [Threat model](docs/03_THREAT_MODEL.md)
4. [Check catalogue](docs/04_CHECK_CATALOGUE.md)
5. [Setup and run, step by step](docs/05_SETUP_AND_RUN.md)
6. [Testing (automated + manual mock scenarios)](docs/06_TESTING.md)
7. [Evaluation method and results](docs/07_EVALUATION.md)
8. [Viva demo script](docs/08_DEMO_SCRIPT.md)
9. [Likely examiner questions](docs/09_VIVA_QA.md)
10. [Design decisions, deviations, limitations](docs/10_DESIGN_DECISIONS.md)
11. [Traceability: proposal -> code -> evidence](docs/11_DISSERTATION_MAPPING.md)

## Safety and ethics

PasskeyBank is **deliberately vulnerable**: run it only on your own machine (it binds to 127.0.0.1 by default). PAWS refuses any host that is not on the target profile's allow-list of lab hosts (exit code 3). Only synthetic personas and generated keys are used; evidence in reports is redacted. Licence: Apache-2.0.
