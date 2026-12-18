#!/usr/bin/env bash
# Scripted viva demo (~10 minutes). Run from the project root:
#   bash scripts/demo.sh            # pauses between acts
#   NO_PAUSE=1 bash scripts/demo.sh # rehearsal / recording
set -u
cd "$(dirname "$0")/.."
PY=${PY:-python3}
PORT=${PORT:-8080}
B=$'\033[1m'; C=$'\033[36m'; X=$'\033[0m'
pause() { [ -n "${NO_PAUSE:-}" ] || read -r -p "   ... press Enter ... " _; }
act()   { echo; echo "${B}${C}== $* ==${X}"; }
bank()  { pkill -f "passkeybank --port $PORT" 2>/dev/null; sleep 0.5
          $PY -m passkeybank --port "$PORT" --flags "$1" --show-flags --quiet >/tmp/passkeybank.log 2>&1 &
          for _ in $(seq 1 40); do curl -sf "http://localhost:$PORT/_lab/health" >/dev/null && return; sleep 0.25; done
          echo "PasskeyBank did not start"; exit 1; }
trap 'pkill -f "passkeybank --port $PORT" 2>/dev/null' EXIT

act "Act 1 - The catalogue: 27 checks, frozen before coding"
$PY -m paws list | tail -12
pause

act "Act 2 - Secure baseline: every switch OFF -> any finding would be a false alarm"
bank ""
$PY -m paws scan --target targets/passkeybank.yaml --base-url "http://localhost:$PORT" --out results/demo-secure
pause

act "Act 3 - Seed four weaknesses (one per area) and scan again"
bank "PK-07,CL-02,AZ-01,SE-02"
$PY -m paws scan --target targets/passkeybank.yaml --base-url "http://localhost:$PORT" --out results/demo-vulnerable
echo "   exit code $? -> a CI pipeline would fail here.  HTML report: results/demo-vulnerable/paws-report.html"
pause

act "Act 4 - How PAWS knew: 'Can Mallory delete Bob's passkey?' step by step"
$PY scripts/walkthrough.py --story cl02 --base-url "http://localhost:$PORT" ${NO_PAUSE:+--no-pause}
pause

act "Act 5 - Ablation: take away the multi-persona model"
$PY -m paws scan --target targets/passkeybank.yaml --base-url "http://localhost:$PORT" --single-persona \
    --checks CL-02,AZ-01,SE-02,PK-07 --out ""
echo "   CL-02 and AZ-01 disappear: a single identity cannot ask 'should Mallory touch Bob's things?'"
pause

act "Act 6 - Browser mode: the same checks through the real front end (Chrome virtual authenticator)"
$PY -m paws crosscheck --target targets/passkeybank.yaml --base-url "http://localhost:$PORT" \
    --checks CL-02,AZ-01,SE-02,SE-03
pause

act "Act 7 - Safe by default: PAWS refuses targets outside the lab allow-list"
$PY - <<'EOF'
import yaml, subprocess, sys, tempfile
p = yaml.safe_load(open("targets/passkeybank.yaml"))
p["base_url"] = "https://www.example.com"; p["safety"]["allow_hosts"] = ["www.example.com"]
f = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False); yaml.safe_dump(p, f); f.close()
r = subprocess.run([sys.executable, "-m", "paws", "scan", "--target", f.name, "--out", ""])
print(f"   exit code {r.returncode} (3 = refused by the safety allow-list)")
EOF
echo; echo "${B}Demo complete.${X} Open results/demo-vulnerable/paws-report.html and results/experiment/summary.md"
