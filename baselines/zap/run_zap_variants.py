"""Run the OWASP ZAP baseline (B1) against every PasskeyBank variant.

Requirements: Docker, and the image ``zaproxy/zap-stable`` (docker pull once).

    python -m baselines.zap.run_zap_variants --reps 5            # all variants
    python -m baselines.zap.run_zap_variants --variants S-SE-03,BASE --reps 1

For each variant:
 1. start PasskeyBank on 0.0.0.0:<port> (reachable from the ZAP container);
 2. use the PAWS *harness* (not its checks) to sign a persona in with a
    passkey and capture the session cookie - the "injected session";
 3. render zap-plan.template.yaml and run ZAP's Automation Framework;
 4. normalise the JSON report to check IDs and append a row to
    results/zap/runs.jsonl, which evaluation.score reads like any tool.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import time
from pathlib import Path

import yaml

from evaluation.lab import ROOT, PasskeyBankServer
from evaluation.run_experiment import load_variants
from paws.adapters import load_adapter
from paws.authenticator.soft import SoftwareAuthenticator
from paws.harness import ProtocolHarness
from paws.http import EvidenceLog, Transport
from paws.personas import World
from paws.runner import load_profile

from .normalise_zap import load_mapping, normalise

HERE = Path(__file__).parent
IMAGE = "zaproxy/zap-stable"


def injected_session(base_url: str) -> str:
    profile = load_profile(ROOT / "targets" / "passkeybank.yaml", base_url)
    t = Transport(base_url, profile["safety"]["allow_hosts"], EvidenceLog())
    adapter = load_adapter(profile, t)
    harness = ProtocolHarness(adapter, SoftwareAuthenticator(base_url, "localhost"))
    adapter.reset()
    alice = World(adapter, harness).persona("alice", credentials=2)
    return alice.main.cookie(profile["session_cookie"])


def run_zap(workdir: Path, target_in_container: str, cookie: str, timeout: int) -> tuple[dict, float]:
    plan = (HERE / "zap-plan.template.yaml").read_text()
    plan = plan.replace("{{TARGET}}", target_in_container).replace("{{COOKIE}}", cookie)
    (workdir / "plan.yaml").write_text(plan)
    cmd = ["docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway",
           "-v", f"{workdir.resolve()}:/zap/wrk:rw", IMAGE,
           "zap.sh", "-cmd", "-autorun", "/zap/wrk/plan.yaml"]
    t0 = time.perf_counter()
    subprocess.run(cmd, check=False, timeout=timeout)
    elapsed = time.perf_counter() - t0
    report = workdir / "zap-report.json"
    if not report.exists():
        raise RuntimeError(f"ZAP produced no report in {workdir}")
    return json.loads(report.read_text()), elapsed


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--variants", default="baseline,singles,multi,blind",
                    help="groups (baseline,singles,multi,blind) or explicit IDs (S-SE-03,BASE)")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--out", default="results/zap")
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    if shutil.which("docker") is None:
        raise SystemExit("Docker is required for the ZAP baseline")
    groups = {"baseline", "singles", "multi", "blind"}
    sel = {v.strip() for v in a.variants.split(",")}
    variants = load_variants(sel & groups or groups)
    if sel - groups:
        variants = [v for v in variants if v["id"] in sel]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    runs = out / "runs.jsonl"
    mapping = load_mapping()
    dec_path = HERE / "manual_decisions.yaml"
    decisions = yaml.safe_load(dec_path.read_text()) if dec_path.exists() else {}
    for v in variants:
        for rep in range(1, a.reps + 1):
            with PasskeyBankServer(v["flags"] or [], flags_file=v.get("flags_file"),
                                   host="0.0.0.0") as srv:
                cookie = injected_session(srv.base_url)
                wd = out / "work" / f"{v['id']}-rep{rep}"
                wd.mkdir(parents=True, exist_ok=True)
                report, elapsed = run_zap(wd, f"http://host.docker.internal:{srv.port}", cookie,
                                          a.timeout)
            n = normalise(report, mapping, decisions or {})
            row = {"tool": "zap", "config": "zap", "variant": v["id"], "kind": v["kind"],
                   "rep": rep, "detected": n["detected"], "runtime_s": round(elapsed, 2),
                   "out_of_scope_alerts": len(n["out_of_scope"]), "manual_review": n["manual_review"]}
            with runs.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")
            print(f"ZAP {v['id']} rep {rep}: {n['detected'] or '-'} "
                  f"({len(n['manual_review'])} to review, {elapsed:.0f}s)", flush=True)
    print(f"\nnext: python -m evaluation.score --runs results/experiment/runs.jsonl --runs {runs}")


if __name__ == "__main__":
    main()
