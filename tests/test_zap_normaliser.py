import json
from pathlib import Path

from baselines.zap.normalise_zap import load_mapping, normalise

FIX = Path(__file__).parent / "fixtures" / "zap-sample-report.json"


def test_two_step_normalisation():
    n = normalise(json.loads(FIX.read_text()), load_mapping())
    assert n["detected"] == ["SE-03"]                      # only the session-cookie alert counts
    assert {a["pluginid"] for a in n["out_of_scope"]} == {"10054", "10038"}
    assert [a["pluginid"] for a in n["manual_review"]] == ["99999"]


def test_manual_decision_applies():
    n = normalise(json.loads(FIX.read_text()), load_mapping(), {"99999:Some Unknown Rule": "AZ-01"})
    assert n["detected"] == ["AZ-01", "SE-03"] and not n["manual_review"]
