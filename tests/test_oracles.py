from paws.oracles import Observation, judge

ALL = {"differential", "state", "policy", "specification"}


def test_pass_fail_and_confidence():
    assert judge([Observation("state", False, "ok")], ALL).status == "PASS"
    v = judge([Observation("differential", True, "x", "medium")], ALL)
    assert (v.status, v.confidence) == ("FAIL", "medium")
    v = judge([Observation("differential", True, "x", "medium"), Observation("state", True, "y", "medium")], ALL)
    assert v.confidence == "high"


def test_ablation_removes_oracle():
    obs = [Observation("state", True, "x")]
    assert judge(obs, ALL - {"state"}).status == "NOT_EXECUTABLE"
