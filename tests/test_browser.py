"""Browser-mode harness (Playwright + virtual authenticator). Slow: ~1 min."""
import pytest

from conftest import playwright_available
from paws.checks import RunConfig
from paws.runner import run_scan

pytestmark = [pytest.mark.browser,
              pytest.mark.skipif(not playwright_available(), reason="Playwright Chromium not installed")]
SUBSET = {"SE-02", "SE-03", "CL-02", "CL-05", "AZ-01", "RC-03"}


def test_protocol_and_browser_agree(bank_factory, profile_for):
    srv = bank_factory(["SE-02", "CL-02", "RC-03"])
    prof = profile_for(srv)
    p = {r.id: r.status for r in run_scan(prof, RunConfig(checks=SUBSET)).results}
    b = {r.id: r.status for r in run_scan(prof, RunConfig(checks=SUBSET, harness_mode="browser")).results}
    assert p == b
    assert {k for k, v in b.items() if v == "FAIL"} == {"SE-02", "CL-02", "RC-03"}


def test_browser_cannot_forge(secure_bank, profile_for):
    scan = run_scan(profile_for(secure_bank), RunConfig(checks={"PK-07"}, harness_mode="browser"))
    assert scan.results[0].status == "NOT_EXECUTABLE"
