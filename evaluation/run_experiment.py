"""Run the controlled experiment (proposal §8.2-8.3).

    python -m evaluation.run_experiment                       # full + ablations, 5 reps
    python -m evaluation.run_experiment --configs full --reps 1 --variants singles
    python -m evaluation.run_experiment --configs browser-only --reps 1

Every configuration runs against every variant from a clean state (fresh
process + in-memory database per variant; the per-check fixture reset gives
each check a clean state too). Results go to ``<out>/runs.jsonl`` and are
*locked* with a SHA-256 in ``<out>/results.sha256`` before any blind variant
is revealed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import sys
import time
from pathlib import Path

import yaml

from paws import __version__
from paws.checks import RunConfig
from paws.oracles import ORACLE_TYPES
from paws.reporting import write_json
from paws.runner import catalogue_hash, load_profile, run_scan

from passkeybank.flags import ALL_FLAGS

from .lab import ROOT, PasskeyBankServer

CONFIGS = {
    "full": lambda: RunConfig(),
    "single-persona": lambda: RunConfig(single_persona=True),
    "no-state": lambda: RunConfig(enabled_oracles=set(ORACLE_TYPES) - {"state"}),
    "browser-only": lambda: RunConfig(harness_mode="browser"),
}


def load_variants(selection: set[str]) -> list[dict]:
    spec = yaml.safe_load((ROOT / "evaluation" / "variants.yaml").read_text())
    out = []
    if "baseline" in selection:
        out.append({"id": "BASE", "flags": [], "kind": "baseline"})
    if "singles" in selection:
        out += [{"id": f"S-{f}", "flags": [f], "kind": "single"} for f in ALL_FLAGS]
    if "multi" in selection:
        out += [{"id": m["id"], "flags": m["flags"], "kind": "multi"} for m in spec["multi"]]
    if "blind" in selection:
        sealed = ROOT / spec["blind_dir"]
        files = sorted(sealed.glob("BLIND-*.flags.enc")) if sealed.exists() else []
        if files and not os.environ.get("PAWS_BLIND_KEY"):
            print("! blind variants found but PAWS_BLIND_KEY is not set - skipping them")
        elif files:
            out += [{"id": f.name.split(".")[0], "flags": None, "kind": "blind",
                     "flags_file": str(f)} for f in files]
    return out


def compact(scan, config_name: str, variant: dict, rep: int) -> dict:
    d = scan.to_dict()
    return {
        "tool": "paws", "config": config_name, "variant": variant["id"], "kind": variant["kind"],
        "rep": rep, "detected": sorted(r.id for r in scan.findings),
        "status": {r.id: r.status for r in scan.results},
        "confidence": {r.id: r.confidence for r in scan.findings},
        "runtime_s": round(scan.duration_s, 4), "requests": scan.total_requests,
        "coverage": d["coverage"]["ratio"], "transitions": d["coverage"]["exercised"],
        "errors": {r.id: (r.error or "")[:300] for r in scan.results if r.status == "ERROR"},
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--configs", default="full,single-persona,no-state,browser-only")
    ap.add_argument("--variants", default="baseline,singles,multi,blind")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--browser-reps", type=int, default=1,
                    help="repetitions for browser-only (slow; default 1)")
    ap.add_argument("--out", default="results/experiment")
    ap.add_argument("--save-reports", action="store_true",
                    help="also keep the full JSON report of rep 1 per config/variant")
    a = ap.parse_args()

    configs = [c.strip() for c in a.configs.split(",") if c.strip()]
    for c in configs:
        if c not in CONFIGS:
            raise SystemExit(f"unknown config {c}; choose from {', '.join(CONFIGS)}")
    variants = load_variants({v.strip() for v in a.variants.split(",")})
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    runs_path = out / "runs.jsonl"
    profile_path = ROOT / "targets" / "passkeybank.yaml"
    meta = {"started": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "paws_version": __version__, "catalogue_sha256": catalogue_hash(),
            "python": sys.version.split()[0], "platform": platform.platform(),
            "configs": configs, "reps": a.reps, "browser_reps": a.browser_reps,
            "variants": [v["id"] for v in variants]}
    total = sum(len(variants) * (a.browser_reps if c == "browser-only" else a.reps) for c in configs)
    print(f"{len(variants)} variants x {configs} -> {total} scans")
    done, t0 = 0, time.time()
    with runs_path.open("w", encoding="utf-8") as fh:
        for v in variants:
            with PasskeyBankServer(v["flags"] or [], flags_file=v.get("flags_file")) as srv:
                profile = load_profile(profile_path, srv.base_url)
                for c in configs:
                    reps = a.browser_reps if c == "browser-only" else a.reps
                    for rep in range(1, reps + 1):
                        scan = run_scan(profile, CONFIGS[c]())
                        row = compact(scan, c, v, rep)
                        fh.write(json.dumps(row) + "\n")
                        fh.flush()
                        if a.save_reports and rep == 1:
                            raw = out / "reports" / c
                            raw.mkdir(parents=True, exist_ok=True)
                            write_json(scan.to_dict(), raw / f"{v['id']}.json")
                        done += 1
                        shown = "hidden" if v["kind"] == "blind" else (",".join(v["flags"]) or "-")
                        print(f"[{done:>4}/{total}] {c:<15} {v['id']:<9} rep {rep}  seeded={shown:<28} "
                              f"found={','.join(row['detected']) or '-'}  {row['runtime_s']:.2f}s",
                              flush=True)
    meta["finished"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    meta["wall_clock_s"] = round(time.time() - t0, 1)
    digest = hashlib.sha256(runs_path.read_bytes()).hexdigest()
    meta["runs_sha256"] = digest
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    (out / "results.sha256").write_text(f"{digest}  runs.jsonl\n")
    print(f"\nresults locked: sha256 {digest}\nnext: python -m evaluation.score --runs {runs_path}")


if __name__ == "__main__":
    main()
