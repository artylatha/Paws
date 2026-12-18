"""Check registry and the context object every check receives."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from ..adapters.base import Unsupported
from ..harness import HarnessUnsupported
from ..oracles import ORACLE_TYPES, Observation

REGISTRY: dict[str, Callable[["CheckContext"], None]] = {}


def check(check_id: str):
    def deco(fn):
        if check_id in REGISTRY:
            raise ValueError(f"duplicate check {check_id}")
        fn.check_id = check_id
        REGISTRY[check_id] = fn
        return fn
    return deco


@dataclass
class RunConfig:
    """Scanner configuration, including the ablation switches (RQ3)."""
    harness_mode: str = "protocol"              # protocol | browser
    single_persona: bool = False
    enabled_oracles: set[str] = field(default_factory=lambda: set(ORACLE_TYPES))
    categories: set[str] | None = None          # e.g. {"PK","CL"}; None = all
    checks: set[str] | None = None              # explicit subset
    headed: bool = False                        # show the browser window

    @property
    def label(self) -> str:
        parts = [self.harness_mode]
        if self.single_persona:
            parts.append("single-persona")
        missing = set(ORACLE_TYPES) - self.enabled_oracles
        if missing:
            parts.append("no-" + "-".join(sorted(missing)))
        return "+".join(parts)


class CheckContext:
    def __init__(self, meta: dict, world, adapter, harness, config: RunConfig) -> None:
        self.meta = meta
        self.world = world
        self.adapter = adapter
        self.harness = harness
        self.config = config
        self.observations: list[Observation] = []
        self.notes: list[str] = []

    # ----------------------------------------------------------- shortcuts
    @property
    def policy(self) -> dict:
        return self.adapter.policy

    def persona(self, name: str, credentials: int = 1):
        return self.world.persona(name, credentials=credentials)

    def same(self, a, b) -> bool:
        return self.world.is_same(a, b)

    def require(self, capability: str) -> None:
        self.adapter.require(capability)

    def require_mutation(self) -> None:
        if not getattr(self.harness, "supports_mutation", False):
            raise HarnessUnsupported("this step needs a non-conforming ceremony (protocol mode)")

    def note(self, text: str) -> None:
        self.notes.append(text)

    def observe(self, oracle: str, violated: bool, summary: str, *, confidence: str = "high",
                evidence=(), **details) -> Observation:
        if oracle not in ORACLE_TYPES:
            raise ValueError(oracle)
        ev = [getattr(e, "exchange", e) for e in evidence if e is not None]
        obs = Observation(oracle, bool(violated), summary, confidence, details, ev)
        self.observations.append(obs)
        return obs


__all__ = ["REGISTRY", "check", "CheckContext", "RunConfig", "Unsupported", "HarnessUnsupported"]
