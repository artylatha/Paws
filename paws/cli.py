"""PAWS command line.

    python -m paws scan --target targets/passkeybank.yaml
    python -m paws scan --target targets/passkeybank.yaml --checks CL-02 --verbose
    python -m paws scan --target targets/passkeybank.yaml --mode browser --headed
    python -m paws scan ... --single-persona --disable-oracle state      # ablations
    python -m paws list
    python -m paws explain CL-02
    python -m paws catalogue --hash
    python -m paws crosscheck --target targets/passkeybank.yaml

Exit codes: 0 = no findings at/above --fail-on, 1 = findings, 2 = scan errors,
3 = refused by the safety allow-list.
"""
from __future__ import annotations

import argparse
import sys
import textwrap

from .checks import RunConfig
from .oracles import ORACLE_TYPES
from .reporting import SEVERITY_ORDER, write_reports
from .runner import CATALOGUE_PATH, catalogue_hash, cvss_score, load_catalogue, load_profile, run_scan
from .safety import TargetNotAllowed

COLORS = {"PASS": "\033[32m", "FAIL": "\033[31m", "ERROR": "\033[35m",
          "NOT_EXECUTABLE": "\033[90m", "N/A": "\033[90m"}
RESET = "\033[0m"


def _c(status: str, enable: bool) -> str:
    return f"{COLORS.get(status, '')}{status}{RESET}" if enable else status


def _csv(value: str | None) -> set[str] | None:
    return {v.strip().upper() for v in value.split(",") if v.strip()} if value else None


def cmd_scan(args) -> int:
    profile = load_profile(args.target, args.base_url)
    enabled = set(ORACLE_TYPES) - {o.lower() for o in (args.disable_oracle or [])}
    config = RunConfig(harness_mode=args.mode, single_persona=args.single_persona,
                       enabled_oracles=enabled, categories=_csv(args.category),
                       checks=_csv(args.checks), headed=args.headed)
    color = sys.stdout.isatty() and not args.no_color
    print(f"PAWS scanning {profile['name']} at {profile['base_url']}  [{config.label}]")

    def progress(r):
        line = f"  {r.id:6} {_c(r.status, color):<{24 if color else 14}} {r.title}"
        if r.status == "FAIL":
            score, sev = cvss_score(r.meta.get("cvss", ""))
            line += f"  [{sev} {score}, {r.confidence}]"
        print(line)
        if args.verbose:
            for o in r.observations:
                mark = "x" if o.violated else "."
                print(f"           {mark} {o.oracle:<13} {o.summary}")
            for n in r.notes:
                print(f"           note: {n}")
        if r.error and (args.verbose or r.status == "ERROR"):
            print(textwrap.indent(r.error.strip()[:600], "           ! "))

    try:
        scan = run_scan(profile, config, owner_override=args.i_own_this_target, progress=progress)
    except TargetNotAllowed as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3
    data = scan.to_dict()
    counts = scan.counts()
    print(f"\n{len(scan.findings)} finding(s) | " +
          ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) +
          f" | coverage {data['coverage']['ratio'] * 100:.0f}% | {scan.duration_s:.2f}s, "
          f"{scan.total_requests} requests")
    if args.out:
        paths = write_reports(data, args.out, formats=args.format.split(","),
                              profile_path=args.target, stem=args.stem)
        for p in paths:
            print(f"  wrote {p}")
    if counts.get("ERROR"):
        return 2
    threshold = args.fail_on.lower()
    if threshold == "none":
        return 0
    floor = {"any": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[threshold]
    for r in scan.findings:
        _, sev = cvss_score(r.meta.get("cvss", ""))
        if SEVERITY_ORDER.get(sev, 0) >= floor:
            return 1
    return 0


def cmd_list(args) -> int:
    cat = load_catalogue()
    current = None
    for c in cat["checks"]:
        prefix = c["id"][:2]
        if prefix != current:
            current = prefix
            print(f"\n{prefix} - {cat['categories'][prefix]}")
        score, sev = cvss_score(c["cvss"])
        print(f"  {c['id']}  {c['title']:<88} {sev or '':>8} {score or ''}")
    print(f"\n{len(cat['checks'])} checks, catalogue SHA-256 {catalogue_hash()}")
    return 0


def cmd_explain(args) -> int:
    cat = {c["id"]: c for c in load_catalogue()["checks"]}
    c = cat.get(args.check.upper())
    if not c:
        print(f"unknown check {args.check}")
        return 2
    score, sev = cvss_score(c["cvss"])
    print(f"{c['id']}: {c['title']}\n")
    for k in ("standards", "oracles", "adversary", "endpoint", "rationale", "remediation"):
        v = c[k]
        print(f"  {k:<12} {', '.join(v) if isinstance(v, list) else ' '.join(str(v).split())}")
    print(f"  {'cvss':<12} {c['cvss']}  ->  {sev} {score}")
    return 0


def cmd_catalogue(args) -> int:
    print(catalogue_hash() if args.hash else CATALOGUE_PATH.read_text(encoding="utf-8"))
    return 0


def cmd_crosscheck(args) -> int:
    """Run the same checks in protocol and browser mode and compare verdicts (§7.3)."""
    profile = load_profile(args.target, args.base_url)
    checks = _csv(args.checks) or {"SE-01", "SE-02", "SE-03", "CL-02", "CL-05", "AZ-01", "AZ-03", "RC-03"}
    verdicts = {}
    for mode in ("protocol", "browser"):
        scan = run_scan(profile, RunConfig(harness_mode=mode, checks=checks, headed=args.headed))
        verdicts[mode] = {r.id: r.status for r in scan.results}
        print(f"{mode:<9} {scan.duration_s:6.2f}s  " +
              " ".join(f"{k}={v}" for k, v in sorted(verdicts[mode].items())))
    diff = [c for c in sorted(checks) if verdicts["protocol"].get(c) != verdicts["browser"].get(c)]
    print("agreement: " + ("100% - protocol mode introduces no artefacts on this subset"
                           if not diff else f"DIFFERENT on {', '.join(diff)}"))
    return 0 if not diff else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="paws", description="Passkey-Aware Workflow Scanner")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a target")
    s.add_argument("--target", required=True, help="target profile YAML")
    s.add_argument("--base-url", help="override base_url/origin from the profile")
    s.add_argument("--mode", choices=["protocol", "browser"], default="protocol")
    s.add_argument("--checks", help="comma-separated check IDs")
    s.add_argument("--category", help="comma-separated categories, e.g. PK,CL")
    s.add_argument("--single-persona", action="store_true", help="ablation: one identity only")
    s.add_argument("--disable-oracle", action="append", choices=list(ORACLE_TYPES),
                   help="ablation: switch an oracle type off (repeatable)")
    s.add_argument("--out", default="results/latest", help="report directory ('' to skip)")
    s.add_argument("--stem", default="paws-report")
    s.add_argument("--format", default="json,html,sarif")
    s.add_argument("--fail-on", default="any", choices=["any", "low", "medium", "high", "critical", "none"])
    s.add_argument("--headed", action="store_true", help="browser mode: show the window")
    s.add_argument("--verbose", "-v", action="store_true")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--i-own-this-target", action="store_true",
                   help="allow a non-lab host that you own (logged in the report)")
    s.set_defaults(fn=cmd_scan)

    sub.add_parser("list", help="list the check catalogue").set_defaults(fn=cmd_list)
    e = sub.add_parser("explain", help="explain one check")
    e.add_argument("check")
    e.set_defaults(fn=cmd_explain)
    c = sub.add_parser("catalogue", help="print the frozen catalogue")
    c.add_argument("--hash", action="store_true")
    c.set_defaults(fn=cmd_catalogue)
    x = sub.add_parser("crosscheck", help="compare protocol vs browser mode verdicts")
    x.add_argument("--target", required=True)
    x.add_argument("--base-url")
    x.add_argument("--checks")
    x.add_argument("--headed", action="store_true")
    x.set_defaults(fn=cmd_crosscheck)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)
