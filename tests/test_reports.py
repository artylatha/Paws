import json

from paws.checks import RunConfig
from paws.reporting import to_sarif, write_reports
from paws.runner import run_scan


def test_reports_written_and_sarif_valid(bank_factory, profile_for, tmp_path):
    srv = bank_factory(["CL-02"])
    data = run_scan(profile_for(srv), RunConfig(checks={"CL-02", "SE-03"})).to_dict()
    paths = write_reports(data, tmp_path, profile_path="targets/passkeybank.yaml")
    assert {p.suffix for p in paths} == {".json", ".html", ".sarif"}
    sarif = to_sarif(data, "targets/passkeybank.yaml")
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and len(run["tool"]["driver"]["rules"]) == 2
    (res,) = run["results"]
    assert res["ruleId"] == "CL-02" and res["level"] == "error"
    assert float(next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "CL-02")
                 ["properties"]["security-severity"]) > 7
    html = (tmp_path / "paws-report.html").read_text()
    assert "CL-02" in html and "State oracle" in html
    finding = next(r for r in data["results"] if r["id"] == "CL-02")
    # evidence is redacted: no raw signatures or cookie values leak into reports
    dumped = json.dumps(finding)
    assert "signature\": \"MEU" not in dumped and finding["cvss"]["vector"].startswith("CVSS:4.0/")
