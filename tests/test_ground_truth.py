"""Regression suite against the labelled benchmark.

The secure baseline must produce zero findings, every single-weakness
variant must produce exactly its own finding, and all 27 weaknesses at once
must all be found (no masking)."""
import pytest

from passkeybank.flags import ALL_FLAGS
from paws.checks import RunConfig
from paws.runner import run_scan


def test_secure_baseline_has_no_findings(secure_bank, profile_for):
    scan = run_scan(profile_for(secure_bank), RunConfig())
    assert scan.counts() == {"PASS": 27}
    assert scan.coverage()["ratio"] == 1.0


@pytest.mark.parametrize("flag", ALL_FLAGS)
def test_single_weakness_detected_exactly(flag, bank_factory, profile_for):
    srv = bank_factory([flag])
    scan = run_scan(profile_for(srv), RunConfig())
    assert [r.id for r in scan.findings] == [flag]
    assert not [r for r in scan.results if r.status == "ERROR"]


def test_all_weaknesses_no_masking(bank_factory, profile_for):
    srv = bank_factory(list(ALL_FLAGS))
    scan = run_scan(profile_for(srv), RunConfig())
    assert sorted(r.id for r in scan.findings) == sorted(ALL_FLAGS)


def test_single_persona_ablation_loses_cross_user_checks(bank_factory, profile_for):
    srv = bank_factory(["CL-02", "AZ-01", "SE-02"])
    full = {r.id for r in run_scan(profile_for(srv), RunConfig()).findings}
    single = {r.id for r in run_scan(profile_for(srv), RunConfig(single_persona=True)).findings}
    assert full == {"CL-02", "AZ-01", "SE-02"}
    assert single == {"SE-02"}          # ownership checks need two identities
