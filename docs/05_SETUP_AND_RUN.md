# 5. Setup and run - step by step

Everything runs on one laptop, offline, with free software. Tested with Python 3.12 and 3.13.

## Step 0 - prerequisites

| | Windows 10/11 | macOS | Linux |
|---|---|---|---|
| Python 3.10+ | python.org installer (tick *Add to PATH*) | `brew install python@3.12` | `sudo apt install python3 python3-venv` |
| Git (optional) | git-scm.com | preinstalled / Xcode tools | `apt install git` |
| Docker (only for ZAP / compose) | Docker Desktop | Docker Desktop | `apt install docker.io` |

## Step 1 - get the code and a virtual environment

```bash
cd paws-project
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium      # only needed for browser mode
```

## Step 2 - prove the installation (2 minutes)

```bash
python -m pytest -m "not browser"   # ~35 s, 62 tests
python -m pytest                     # everything incl. browser mode, ~60 s, 64 tests
```
Expected last line: `64 passed`. The suite starts its own servers on free ports.

## Step 3 - start PasskeyBank (terminal 1)

```bash
python -m passkeybank --port 8080 --show-flags                     # secure baseline
python -m passkeybank --port 8080 --flags CL-02,AZ-01,SE-02 --show-flags   # 3 weaknesses
python -m passkeybank --list-flags                                 # what each switch does
```
Open <http://localhost:8080>. The orange banner (because of `--show-flags`) lists the seeded weaknesses - use it in demos only.

**Try a real passkey.** Create an account in Chrome/Edge/Safari - Windows Hello, Touch ID or your phone will ask for your fingerprint/PIN. `localhost` counts as a secure context, so this works without HTTPS. (ES256, RS256 and EdDSA keys are all supported.)

## Step 4 - scan it with PAWS (terminal 2)

```bash
python -m paws scan --target targets/passkeybank.yaml
```
Reports appear in `results/latest/`:
* `paws-report.html` - open in a browser (summary cards, coverage, every finding with oracle evidence)
* `paws-report.json` - machine-readable, includes redacted request/response evidence
* `paws-report.sarif` - upload to GitHub code scanning

Useful options:

| Option | Meaning |
|---|---|
| `--checks CL-02,SE-02` / `--category PK,CL` | run a subset |
| `-v` | print every oracle observation |
| `--mode browser` (`--headed` to watch) | drive the real UI with Chrome's virtual authenticator |
| `--single-persona`, `--disable-oracle state` | ablations |
| `--fail-on high` | CI gate: exit 1 only for High/Critical findings |
| `--base-url http://localhost:8081` | scan another port |
| `--out ""` | no report files |

Exit codes: `0` clean, `1` findings, `2` scan errors, `3` refused by safety allow-list.

## Step 5 - other commands

```bash
python -m paws list                       # the 27 checks with CVSS v4 scores
python -m paws explain RC-04              # one check in detail
python -m paws catalogue --hash           # SHA-256 of the frozen catalogue
python -m paws crosscheck --target targets/passkeybank.yaml   # protocol vs browser verdicts
python scripts/walkthrough.py --story cl02   # narrated attack, also: pk07, se02
python scripts/demo.py                    # the full viva demo (see 08_DEMO_SCRIPT.md), any OS
```

## Step 6 - the experiment (proposal §8)

```bash
python -m evaluation.run_experiment --reps 5 --save-reports   # ~25 min; results/experiment/
python -m evaluation.score --runs results/experiment/runs.jsonl
```
Then read `results/experiment/summary.md` and the three figures `fig_*.png`.

Blind variants need the third party's key: `export PAWS_BLIND_KEY=...` before running (see 07_EVALUATION.md). Without it, they are skipped and everything else still runs.

## Step 7 - ZAP baseline (needs Docker)

```bash
docker pull zaproxy/zap-stable
python -m baselines.zap.run_zap_variants --reps 5           # results/zap/runs.jsonl
python -m evaluation.score --runs results/experiment/runs.jsonl --runs results/zap/runs.jsonl
```
Review `results/zap/work/*/manual_review.csv` and record decisions in `baselines/zap/manual_decisions.yaml` (two-step validation).

## Step 8 - transfer study (RQ4)

```bash
python -m evaluation.run_transfer --reps 10      # results/transfer/summary.md + HTML report
```

## Docker alternative

```bash
FLAGS=CL-02,AZ-01 docker compose up -d passkeybank      # http://localhost:8080
docker compose --profile scan run --rm paws             # reports in results/docker/
docker compose down
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Address already in use` | another PasskeyBank is running: use `--port 8081` (and `--base-url` for PAWS) |
| Browser mode: `Executable doesn't exist` | `python -m playwright install chromium` |
| Real passkey fails in your own browser | use `http://localhost:...` (not `127.0.0.1`), Chrome/Edge/Safari, and make sure the device has a PIN/biometric |
| `REFUSED: ... not a lab host` | intended: PAWS only scans hosts on the profile's allow-list |
| Every check `ERROR` | is PasskeyBank running on the URL in the profile/`--base-url`? |
