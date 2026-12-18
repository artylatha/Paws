"""Score tool outputs against the ground truth (proposal §8.4-8.6).

    python -m evaluation.score --runs results/experiment/runs.jsonl
    python -m evaluation.score --runs results/experiment/runs.jsonl \
                               --runs results/zap/runs.jsonl        # add the ZAP baseline

Unit of analysis: a (variant, check) pair. It is *positive* when the variant
seeds that check's weakness. A tool "detects" a pair when it reports that
check ID in the majority of repetitions. Outputs ``metrics.json``,
``summary.md``, ``detection_matrix.csv`` and figures.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

import yaml

from passkeybank.flags import ALL_FLAGS

from .lab import ROOT
from .stats import mcnemar_exact, median_iqr, safe_div, wilson

CATS = ["PK", "CL", "AZ", "SE", "RC"]
CAT_NAMES = {"PK": "Ceremony validation", "CL": "Credential lifecycle", "AZ": "API authorization",
             "SE": "Session management", "RC": "Account recovery"}


def truth_for(variant: str) -> list[str] | None:
    if variant == "BASE":
        return []
    if variant.startswith("S-"):
        return [variant[2:]]
    spec = yaml.safe_load((ROOT / "evaluation" / "variants.yaml").read_text())
    for m in spec["multi"]:
        if m["id"] == variant:
            return list(m["flags"])
    revealed = ROOT / spec["blind_dir"] / "revealed.json"
    if variant.startswith("BLIND-") and revealed.exists():
        return json.loads(revealed.read_text()).get(variant)
    return None   # unknown (blind, not yet revealed) -> excluded


def load_runs(paths: list[str]) -> list[dict]:
    rows = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            rows += [json.loads(line) for line in fh if line.strip()]
    for r in rows:
        r.setdefault("config", r.get("tool", "tool"))
        r["system"] = r["config"] if r.get("tool", "paws") == "paws" else r["tool"]
    return rows


def majority(rows: list[dict]) -> dict[str, set[str]]:
    """variant -> set of check IDs detected in > half of the reps."""
    by_var: dict[str, list[set[str]]] = defaultdict(list)
    for r in rows:
        by_var[r["variant"]].append(set(r["detected"]))
    out = {}
    for v, sets in by_var.items():
        counts: dict[str, int] = defaultdict(int)
        for s in sets:
            for c in s:
                counts[c] += 1
        out[v] = {c for c, k in counts.items() if k > len(sets) / 2}
    return out


def stability(rows: list[dict]) -> float:
    by_var: dict[str, list[frozenset]] = defaultdict(list)
    for r in rows:
        by_var[r["variant"]].append(frozenset(r["detected"]))
    agree = [len(set(s)) == 1 for s in by_var.values() if len(s) > 1]
    return sum(agree) / len(agree) if agree else float("nan")


def confusion(detected: dict[str, set[str]], variants: list[str], cat: str | None = None):
    tp = fp = fn = tn = 0
    for v in variants:
        truth = set(truth_for(v) or [])
        found = detected.get(v, set())
        for c in ALL_FLAGS:
            if cat and not c.startswith(cat):
                continue
            pos, hit = c in truth, c in found
            tp += pos and hit
            fn += pos and not hit
            fp += (not pos) and hit
            tn += (not pos) and (not hit)
    return tp, fp, fn, tn


def metrics(tp, fp, fn, tn) -> dict:
    p, r = safe_div(tp, tp + fp), safe_div(tp, tp + fn)
    f1 = safe_div(2 * p * r, p + r) if not (math.isnan(p) or math.isnan(r)) else float("nan")
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": p, "precision_ci": wilson(tp, tp + fp),
            "recall": r, "recall_ci": wilson(tp, tp + fn),
            "f1": f1, "fpr": safe_div(fp, fp + tn), "fpr_ci": wilson(fp, fp + tn)}


def fmt(x, ci=None) -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "n/a"
    s = f"{x:.3f}"
    if ci and not math.isnan(ci[0]):
        s += f" [{ci[0]:.2f}, {ci[1]:.2f}]"
    return s


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", action="append", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument("--reference", default="full", help="system that ablations/baselines are compared to")
    a = ap.parse_args()
    rows = load_runs(a.runs)
    out = Path(a.out or Path(a.runs[0]).parent)
    systems = list(dict.fromkeys(r["system"] for r in rows))
    scored_variants = sorted({r["variant"] for r in rows if truth_for(r["variant"]) is not None})
    singles = [f"S-{f}" for f in ALL_FLAGS]
    excluded = sorted({r["variant"] for r in rows} - set(scored_variants))

    result: dict = {"systems": {}, "excluded_variants": excluded}
    det_by_sys = {}
    for s in systems:
        srows = [r for r in rows if r["system"] == s]
        det = majority(srows)
        det_by_sys[s] = det
        overall = metrics(*confusion(det, scored_variants))
        single = metrics(*confusion(det, [v for v in singles if v in det]))
        base_fp = len(det.get("BASE", set())) if "BASE" in det else None
        per_cat = {c: metrics(*confusion(det, [v for v in scored_variants if v in det], c)) for c in CATS}
        rt = [r["runtime_s"] for r in srows if "runtime_s" in r]
        med, q1, q3 = median_iqr(rt)
        cov = [r.get("coverage", float("nan")) for r in srows]
        result["systems"][s] = {
            "runs": len(srows), "reps": max((r.get("rep", 1) for r in srows), default=1),
            "overall": overall, "single_weakness": single, "per_category": per_cat,
            "baseline_false_positives": base_fp,
            "runtime_s": {"median": med, "q1": q1, "q3": q3, "max": max(rt) if rt else None},
            "coverage_mean": sum(cov) / len(cov) if cov else None,
            "stability": stability(srows),
            "multi_missed": {v: sorted(set(truth_for(v) or []) - det.get(v, set()))
                             for v in scored_variants if v.startswith(("MULTI", "BLIND"))},
        }

    # Paired tests over the 27 single-weakness variants
    tests = {}
    ref = a.reference if a.reference in det_by_sys else systems[0]

    def detected_vector(s, flags):
        return [f in det_by_sys[s].get(f"S-{f}", set()) for f in flags]
    for s in systems:
        if s == ref:
            continue
        tests[f"{ref} vs {s} (all 27)"] = mcnemar_exact(detected_vector(ref, ALL_FLAGS),
                                                        detected_vector(s, ALL_FLAGS)).__dict__
        clz = [f for f in ALL_FLAGS if f[:2] in ("CL", "AZ")]
        tests[f"{ref} vs {s} (CL+AZ, H3)"] = mcnemar_exact(detected_vector(ref, clz),
                                                           detected_vector(s, clz)).__dict__
    result["mcnemar"] = tests
    if ref in result["systems"]:
        p = result["systems"][ref]["overall"]
        result["hypotheses"] = {
            "H2_precision_ge_0.90": {"precision": p["precision"], "wilson_95": p["precision_ci"],
                                     "supported_point": p["precision"] >= 0.90,
                                     "supported_lower_bound": p["precision_ci"][0] >= 0.90},
        }
        zap = next((s for s in systems if s.lower().startswith("zap")), None)
        if zap:
            t = tests.get(f"{ref} vs {zap} (all 27)")
            result["hypotheses"]["H1_paws_beats_zap"] = dict(t, supported=t["p_value"] < 0.05 and t["b"] > t["c"])
            result["incremental_findings"] = sorted(
                f for f in ALL_FLAGS if f in det_by_sys[ref].get(f"S-{f}", set())
                and f not in det_by_sys[zap].get(f"S-{f}", set()))
        sp = f"{ref} vs single-persona (CL+AZ, H3)"
        if sp in tests:
            result["hypotheses"]["H3_persona_model_matters"] = dict(
                tests[sp], supported=tests[sp]["p_value"] < 0.05 and tests[sp]["b"] > tests[sp]["c"])

    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(result, indent=2, default=str))

    # detection matrix (single-weakness variants)
    with (out / "detection_matrix.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["weakness"] + systems)
        for f in ALL_FLAGS:
            w.writerow([f] + [int(f in det_by_sys[s].get(f"S-{f}", set())) for s in systems])

    write_summary(out, result, systems, det_by_sys)
    try:
        from .figures import make_figures
        make_figures(out, result, systems, det_by_sys)
    except Exception as exc:  # noqa: BLE001
        print(f"(figures skipped: {exc})")
    print((out / "summary.md").read_text())


def write_summary(out: Path, res: dict, systems: list[str], det) -> None:
    L = ["# PAWS evaluation summary", ""]
    if res["excluded_variants"]:
        L += [f"Excluded (ground truth not yet revealed): {', '.join(res['excluded_variants'])}", ""]
    L += ["## Overall detection quality (all scored variants, majority vote over repetitions)", "",
          "| System | Runs | TP | FP | FN | Precision [95% CI] | Recall [95% CI] | F1 | FPR | Baseline FPs | Runtime median (IQR) s | Coverage | Stability |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in systems:
        x = res["systems"][s]
        o, rt = x["overall"], x["runtime_s"]
        L.append(f"| {s} | {x['runs']} | {o['tp']} | {o['fp']} | {o['fn']} | {fmt(o['precision'], o['precision_ci'])} | "
                 f"{fmt(o['recall'], o['recall_ci'])} | {fmt(o['f1'])} | {fmt(o['fpr'])} | "
                 f"{x['baseline_false_positives']} | {rt['median']:.2f} ({rt['q1']:.2f}-{rt['q3']:.2f}) | "
                 f"{(x['coverage_mean'] or 0) * 100:.0f}% | {fmt(x['stability'])} |")
    L += ["", "## Recall per category (single + multi + revealed blind variants)", "",
          "| System | " + " | ".join(f"{c} {CAT_NAMES[c]}" for c in CATS) + " |",
          "|---|" + "---|" * len(CATS)]
    for s in systems:
        pc = res["systems"][s]["per_category"]
        L.append(f"| {s} | " + " | ".join(f"{pc[c]['tp']}/{pc[c]['tp'] + pc[c]['fn']} ({fmt(pc[c]['recall'])})"
                                           for c in CATS) + " |")
    L += ["", "## Paired comparisons (McNemar exact, single-weakness variants)", ""]
    for name, t in res["mcnemar"].items():
        orr = "inf" if t["odds_ratio"] is None else f"{t['odds_ratio']:.2f}"
        L.append(f"- **{name}**: reference-only detections b = {t['b']}, other-only c = {t['c']}, "
                 f"p = {t['p_value']:.4g}, odds ratio = {orr}")
    if "hypotheses" in res:
        L += ["", "## Hypotheses", ""]
        for k, v in res["hypotheses"].items():
            L.append(f"- **{k}**: " + ", ".join(f"{kk} = {vv}" for kk, vv in v.items()))
    if "incremental_findings" in res:
        L += ["", f"Incremental findings (detected by PAWS, missed by ZAP): {', '.join(res['incremental_findings'])}"]
    L += ["", "## Detection matrix (single-weakness variants)", "",
          "| Weakness | " + " | ".join(systems) + " |", "|---|" + "---|" * len(systems)]
    for f in ALL_FLAGS:
        L.append(f"| {f} | " + " | ".join("✔" if f in det[s].get(f"S-{f}", set()) else "·" for s in systems) + " |")
    missed = {s: res["systems"][s]["multi_missed"] for s in systems}
    L += ["", "## Multi-weakness / blind variants: missed weaknesses", ""]
    for s, m in missed.items():
        L.append(f"- {s}: " + (", ".join(f"{v}: {', '.join(x) or 'none'}" for v, x in m.items()) or "n/a"))
    (out / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
