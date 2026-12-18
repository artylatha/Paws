"""Oracle engine.

A finding is raised only when an enabled oracle is violated, and always with
captured evidence. Four oracle types are used:

* **differential** - the same request from an authorised and an unauthorised
  persona should get different outcomes; identical success = violation.
* **state** - after an action, look at the effect through the legitimate
  owner's own view (e.g. did Bob's credential list change?).
* **policy** - compare observed behaviour with a rule declared in the target
  profile (cookie attributes, timeouts, token entropy).
* **specification** - a deliberately non-conforming WebAuthn response
  (WebAuthn §7.1/§7.2) must be rejected.

The ablation study switches individual oracle types off; a check whose every
observation comes from disabled oracles can no longer produce a finding.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ORACLE_TYPES = ("differential", "state", "policy", "specification")
CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Observation:
    oracle: str
    violated: bool
    summary: str
    confidence: str = "high"
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[Any] = field(default_factory=list)   # Exchange objects

    def to_dict(self) -> dict:
        return {"oracle": self.oracle, "violated": self.violated, "summary": self.summary,
                "confidence": self.confidence, "details": self.details,
                "evidence": [e.to_dict() for e in self.evidence]}


@dataclass
class Verdict:
    status: str                    # PASS | FAIL | NOT_EXECUTABLE | N/A | ERROR
    confidence: str | None
    observations: list[Observation]
    reason: str = ""


def judge(observations: list[Observation], enabled: set[str]) -> Verdict:
    active = [o for o in observations if o.oracle in enabled]
    if not active:
        return Verdict("NOT_EXECUTABLE", None, observations,
                       "no observation from an enabled oracle")
    violations = [o for o in active if o.violated]
    if not violations:
        return Verdict("PASS", None, observations)
    conf = max(violations, key=lambda o: CONFIDENCE_ORDER[o.confidence]).confidence
    # Two independent oracle types agreeing raises confidence.
    if len({o.oracle for o in violations}) >= 2:
        conf = "high"
    return Verdict("FAIL", conf, observations)
