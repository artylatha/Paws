"""RQ4 transfer: PAWS, unchanged, against an independent py_webauthn app."""
from evaluation.lab import PasskeyBankServer
from paws.checks import RunConfig
from paws.runner import run_scan


def test_notesvault_transfer(profile_for):
    with PasskeyBankServer(app="transfer_target.notesvault") as srv:
        scan = run_scan(profile_for(srv, "notesvault.yaml"), RunConfig())
    status = {r.id: r.status for r in scan.results}
    # the library-verified ceremony steps hold: no false positives there
    for c in ("PK-02", "PK-03", "PK-04", "PK-05", "PK-07", "PK-08", "PK-09", "PK-10"):
        assert status[c] == "PASS", c
    # capabilities the app does not have are reported honestly as N/A
    for c in ("AZ-02", "AZ-04", "RC-01", "RC-02", "RC-03", "RC-04", "CL-03", "SE-04"):
        assert status[c] == "N/A", c
    # confirmed weaknesses of a cookie-session tutorial-style implementation
    assert {r.id for r in scan.findings} == {"PK-01", "PK-06", "CL-04", "CL-05", "SE-02", "SE-03"}
