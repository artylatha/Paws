"""Cross-platform viva demo (Windows PowerShell, macOS, Linux).

    python scripts/demo.py              # pauses between acts
    python scripts/demo.py --no-pause   # rehearsal
    python scripts/demo.py --skip-browser

Same seven acts as scripts/demo.sh; servers are started and stopped for you.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
if os.name == "nt":
    os.system("")  # enable ANSI colours in Windows terminals

from evaluation.lab import PasskeyBankServer  # noqa: E402

B, C, X = "\033[1m", "\033[36m", "\033[0m"
PY = sys.executable


def act(title: str) -> None:
    print(f"\n{B}{C}== {title} =={X}")


def run(*args: str) -> int:
    return subprocess.call([PY, *args])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-pause", action="store_true")
    ap.add_argument("--skip-browser", action="store_true")
    a = ap.parse_args()

    def pause():
        if not a.no_pause:
            input("   ... press Enter ... ")

    act("Act 1 - The catalogue: 27 checks, frozen before coding")
    run("-m", "paws", "list")
    pause()

    act("Act 2 - Secure baseline: every switch OFF -> any finding would be a false alarm")
    with PasskeyBankServer([]) as srv:
        run("-m", "paws", "scan", "--target", "targets/passkeybank.yaml", "--base-url", srv.base_url,
            "--out", "results/demo-secure")
    pause()

    act("Act 3 - Seed four weaknesses (one per area) and scan again")
    with PasskeyBankServer(["PK-07", "CL-02", "AZ-01", "SE-02"]) as srv:
        code = run("-m", "paws", "scan", "--target", "targets/passkeybank.yaml",
                   "--base-url", srv.base_url, "--out", "results/demo-vulnerable")
        print(f"   exit code {code} -> a CI pipeline would fail here. "
              "Report: results/demo-vulnerable/paws-report.html")
        pause()

        act("Act 4 - How PAWS knew: 'Can Mallory delete Bob's passkey?' step by step")
        run("scripts/walkthrough.py", "--story", "cl02", "--base-url", srv.base_url,
            *(["--no-pause"] if a.no_pause else []))
        pause()

        act("Act 5 - Ablation: take away the multi-persona model")
        run("-m", "paws", "scan", "--target", "targets/passkeybank.yaml", "--base-url", srv.base_url,
            "--single-persona", "--checks", "CL-02,AZ-01,SE-02,PK-07", "--out", "")
        print("   CL-02 and AZ-01 disappear: one identity cannot ask 'should Mallory touch Bob's things?'")
        pause()

        if not a.skip_browser:
            act("Act 6 - Browser mode: same checks through the real UI (Chrome virtual authenticator)")
            run("-m", "paws", "crosscheck", "--target", "targets/passkeybank.yaml",
                "--base-url", srv.base_url, "--checks", "CL-02,AZ-01,SE-02,SE-03")
            pause()

    act("Act 7 - Safe by default: PAWS refuses targets outside the lab allow-list")
    import yaml
    p = yaml.safe_load((ROOT / "targets" / "passkeybank.yaml").read_text())
    p["base_url"] = "https://www.example.com"
    p["safety"]["allow_hosts"] = ["www.example.com"]
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        yaml.safe_dump(p, fh)
    code = run("-m", "paws", "scan", "--target", fh.name, "--out", "")
    print(f"   exit code {code} (3 = refused by the safety allow-list)")
    print(f"\n{B}Demo complete.{X} Open results/demo-vulnerable/paws-report.html "
          "and results/experiment/summary.md")


if __name__ == "__main__":
    main()
