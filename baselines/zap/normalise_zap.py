"""Normalise a ZAP traditional-json report into PAWS check IDs.

    python -m baselines.zap.normalise_zap zap-report.json --variant S-SE-03
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import yaml

HERE = Path(__file__).parent


def load_mapping(path: Path | None = None) -> dict:
    return yaml.safe_load((path or HERE / "zap_rule_mapping.yaml").read_text())


def normalise(report: dict, mapping: dict, decisions: dict | None = None) -> dict:
    rules = mapping["rules"]
    ooc = set(mapping.get("out_of_catalogue", []))
    cookie = mapping.get("session_cookie", "")
    decisions = decisions or {}
    detected, review, out_of_scope = set(), [], []
    for site in report.get("site", []):
        for al in site.get("alerts", []):
            pid = str(al.get("pluginid") or al.get("alertRef", "")).split("-")[0]
            name = al.get("alert") or al.get("name")
            if pid in rules:
                rule = rules[pid]
                inst = al.get("instances", [])
                if rule.get("param_is_session_cookie") and not any(
                        i.get("param") == cookie for i in inst):
                    out_of_scope.append({"pluginid": pid, "alert": name, "reason": "other cookie"})
                    continue
                if rule["check"] == "REVIEW":
                    key = f"{pid}:{name}"
                    if key in decisions:
                        if decisions[key]:
                            detected.add(decisions[key])
                    else:
                        review.append({"pluginid": pid, "alert": name, "instances": len(inst)})
                    continue
                detected.add(rule["check"])
            elif pid in ooc:
                out_of_scope.append({"pluginid": pid, "alert": name})
            else:
                key = f"{pid}:{name}"
                if key in decisions:
                    if decisions[key]:
                        detected.add(decisions[key])
                else:
                    review.append({"pluginid": pid, "alert": name,
                                   "instances": len(al.get("instances", []))})
    return {"detected": sorted(detected), "manual_review": review, "out_of_scope": out_of_scope}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--variant", required=True)
    ap.add_argument("--rep", type=int, default=1)
    ap.add_argument("--runtime", type=float, default=None)
    ap.add_argument("--decisions", default=str(HERE / "manual_decisions.yaml"))
    ap.add_argument("--append", default=None, help="append a runs.jsonl row to this file")
    a = ap.parse_args()
    report = json.loads(Path(a.report).read_text())
    decisions = yaml.safe_load(Path(a.decisions).read_text()) if Path(a.decisions).exists() else {}
    n = normalise(report, load_mapping(), decisions or {})
    row = {"tool": "zap", "config": "zap", "variant": a.variant, "rep": a.rep,
           "detected": n["detected"], "runtime_s": a.runtime,
           "out_of_scope_alerts": len(n["out_of_scope"]), "manual_review": n["manual_review"]}
    print(json.dumps(row, indent=2))
    if a.append:
        with open(a.append, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    if n["manual_review"]:
        out = Path(a.report).with_name("manual_review.csv")
        with out.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["pluginid", "alert", "instances"])
            w.writeheader()
            w.writerows(n["manual_review"])
        print(f"{len(n['manual_review'])} alert(s) need manual review -> {out}")


if __name__ == "__main__":
    main()
