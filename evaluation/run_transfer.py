"""Transfer & practicality study (RQ4): PAWS, unchanged, against NotesVault.

    python -m evaluation.run_transfer --reps 10

Records run-to-run stability (identical verdicts across all repetitions),
runtime, and writes one full HTML/JSON/SARIF report for manual confirmation
of each candidate finding.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from paws.checks import RunConfig
from paws.reporting import write_reports
from paws.runner import load_profile, run_scan

from .lab import ROOT, PasskeyBankServer
from .stats import median_iqr


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--out", default="results/transfer")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for rep in range(1, a.reps + 1):
        with PasskeyBankServer(app="transfer_target.notesvault") as srv:
            prof = load_profile(ROOT / "targets" / "notesvault.yaml", srv.base_url)
            scan = run_scan(prof, RunConfig())
            if rep == 1:
                write_reports(scan.to_dict(), out, profile_path="targets/notesvault.yaml",
                              stem="notesvault-report")
            rows.append({"rep": rep, "status": {r.id: r.status for r in scan.results},
                         "detected": sorted(r.id for r in scan.findings),
                         "runtime_s": round(scan.duration_s, 3), "requests": scan.total_requests,
                         "coverage": scan.coverage()["ratio"]})
            print(f"rep {rep}: {rows[-1]['detected']}  {scan.duration_s:.2f}s")
    (out / "runs.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    verdicts = Counter(json.dumps(r["status"], sort_keys=True) for r in rows)
    med, q1, q3 = median_iqr([r["runtime_s"] for r in rows])
    first = rows[0]["status"]
    lines = ["# Transfer study - NotesVault (py_webauthn, Flask cookie session)", "",
             f"Repetitions: {a.reps}; identical verdict vectors: {verdicts.most_common(1)[0][1]}/{a.reps} "
             f"(stability {verdicts.most_common(1)[0][1] / a.reps:.0%})",
             f"Runtime median {med:.2f}s (IQR {q1:.2f}-{q3:.2f}); workflow coverage "
             f"{rows[0]['coverage'] * 100:.0f}%", "",
             "| Check | Verdict |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in first.items()]
    lines += ["", "Candidate findings must be confirmed manually - see docs/07_EVALUATION.md §Transfer."]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print((out / "summary.md").read_text())


if __name__ == "__main__":
    main()
