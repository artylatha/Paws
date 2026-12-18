"""Report writers: JSON (machine), HTML (human) and SARIF 2.1.0 (CI dashboards)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0, None: 0}


def write_json(data: dict, path: Path) -> Path:
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


def write_html(data: dict, path: Path) -> Path:
    env = Environment(loader=FileSystemLoader(Path(__file__).with_name("templates")),
                      autoescape=select_autoescape(["html", "j2"]))
    env.filters["tojson_pretty"] = lambda v: json.dumps(v, indent=2, default=str)
    tpl = env.get_template("report.html.j2")
    findings = sorted([r for r in data["results"] if r["status"] == "FAIL"],
                      key=lambda r: -(r["cvss"]["score"] or 0))
    path.write_text(tpl.render(d=data, findings=findings, version=__version__), encoding="utf-8")
    return path


def _sarif_level(sev: str | None) -> str:
    return {"Critical": "error", "High": "error", "Medium": "warning"}.get(sev or "", "note")


def _profile_line(profile_path: str | None, endpoint: str | None) -> int:
    if not profile_path or not endpoint:
        return 1
    try:
        lines = Path(profile_path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return 1
    path_part = endpoint.split(" ", 1)[-1].split("{")[0].rstrip("/")
    for i, line in enumerate(lines, 1):
        if path_part and path_part in line:
            return i
    return 1


def to_sarif(data: dict, profile_path: str | None = None) -> dict:
    rules, results = [], []
    for r in data["results"]:
        rules.append({
            "id": r["id"], "name": r["title"].replace(" ", ""),
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": f"{r['title']}. Standards: {', '.join(r['standards'])}."},
            "help": {"text": r["remediation"],
                     "markdown": f"**Remediation.** {r['remediation']}\n\n"
                                 f"**Standards.** {', '.join(r['standards'])}\n\n"
                                 f"**CVSS v4.0.** `{r['cvss']['vector']}`"},
            "properties": {"tags": ["security", "passkey", "webauthn", r["category"]],
                           "security-severity": str(r["cvss"]["score"] or 0.0),
                           "precision": "high"},
        })
        if r["status"] != "FAIL":
            continue
        violated = [o for o in r["observations"] if o["violated"]]
        msg = f"{r['id']} {r['title']} - FAIL ({r['confidence']} confidence). " + \
              " | ".join(o["summary"] for o in violated)
        uri = profile_path or "paws-target-profile.yaml"
        results.append({
            "ruleId": r["id"], "level": _sarif_level(r["cvss"]["severity"]),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": uri},
                                     "region": {"startLine": _profile_line(profile_path, r["endpoint"])}},
                "logicalLocations": [{"name": r["endpoint"] or "", "kind": "resource"}]}],
            "partialFingerprints": {"pawsFinding/v1": hashlib.sha256(
                f"{r['id']}|{r['endpoint']}|{data['target']['name']}".encode()).hexdigest()},
            "properties": {"oracles": sorted({o['oracle'] for o in violated}),
                           "cvssVector": r["cvss"]["vector"], "personas": [
                               p["persona"] for p in r["personas"]]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "PAWS", "fullName": "Passkey-Aware Workflow Scanner",
                                "version": __version__, "semanticVersion": __version__,
                                "informationUri": "https://github.com/your-org/paws",
                                "rules": rules}},
            "automationDetails": {"id": f"paws/{data['target']['name']}/{data['config']['label']}"},
            "invocations": [{"executionSuccessful": True,
                             "properties": {"target": data["target"], "config": data["config"]}}],
            "results": results,
        }],
    }


def write_sarif(data: dict, path: Path, profile_path: str | None = None) -> Path:
    path.write_text(json.dumps(to_sarif(data, profile_path), indent=2), encoding="utf-8")
    return path


def write_reports(data: dict, outdir: str | Path, formats=("json", "html", "sarif"),
                  profile_path: str | None = None, stem: str = "paws-report") -> list[Path]:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if "json" in formats:
        written.append(write_json(data, out / f"{stem}.json"))
    if "html" in formats:
        written.append(write_html(data, out / f"{stem}.html"))
    if "sarif" in formats:
        written.append(write_sarif(data, out / f"{stem}.sarif", profile_path))
    return written
