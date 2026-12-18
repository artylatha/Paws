"""Workflow orchestrator: loads the target profile, runs each check against a
fresh fixture, judges observations with the oracle engine and collects the
results that the reporters render."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import os
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import __version__
from .adapters import TRANSITIONS, Unsupported, load_adapter
from .authenticator.soft import SoftwareAuthenticator
from .checks import REGISTRY, CheckContext, RunConfig
from .harness import CeremonyFailed, HarnessUnsupported, ProtocolHarness
from .http import EvidenceLog, Transport
from .oracles import judge
from .personas import World
from .safety import validate_allow_list

CATALOGUE_PATH = Path(__file__).with_name("catalogue.yaml")


def load_catalogue() -> dict:
    with open(CATALOGUE_PATH, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def catalogue_hash() -> str:
    return hashlib.sha256(CATALOGUE_PATH.read_bytes()).hexdigest()


def cvss_score(vector: str) -> tuple[float | None, str | None]:
    try:
        from cvss import CVSS4
        c = CVSS4(vector)
        return float(c.base_score), str(c.severity)
    except Exception:  # noqa: BLE001 - scoring is a "could" item; degrade gracefully
        return None, None


def load_profile(path: str | os.PathLike, base_url: str | None = None) -> dict:
    with open(path, encoding="utf-8") as fh:
        profile = yaml.safe_load(fh)
    profile = copy.deepcopy(profile)
    if base_url:
        profile["base_url"] = base_url.rstrip("/")
        profile["origin"] = base_url.rstrip("/")
    return profile


@dataclass
class CheckResult:
    id: str
    title: str
    category: str
    status: str
    confidence: str | None
    observations: list
    notes: list[str]
    personas: list[dict]
    duration_s: float
    requests: int
    meta: dict
    error: str | None = None

    @property
    def is_finding(self) -> bool:
        return self.status == "FAIL"

    def to_dict(self) -> dict:
        score, sev = cvss_score(self.meta.get("cvss", ""))
        return {
            "id": self.id, "title": self.title, "category": self.category,
            "status": self.status, "confidence": self.confidence,
            "endpoint": self.meta.get("endpoint"), "standards": self.meta.get("standards", []),
            "oracles_declared": self.meta.get("oracles", []),
            "adversary": self.meta.get("adversary"),
            "cvss": {"vector": self.meta.get("cvss"), "score": score, "severity": sev,
                     "rationale": self.meta.get("rationale")},
            "remediation": " ".join(str(self.meta.get("remediation", "")).split()),
            "observations": [o.to_dict() for o in self.observations],
            "notes": self.notes, "personas": self.personas,
            "duration_s": round(self.duration_s, 3), "requests": self.requests,
            "error": self.error,
        }


@dataclass
class ScanResult:
    target: dict
    config: RunConfig
    started: str
    duration_s: float
    results: list[CheckResult]
    transitions: set[str]
    catalogue_sha256: str
    owner_override: bool = False
    total_requests: int = 0
    extra: dict = field(default_factory=dict)

    @property
    def findings(self) -> list[CheckResult]:
        return [r for r in self.results if r.is_finding]

    def counts(self) -> dict:
        out: dict[str, int] = {}
        for r in self.results:
            out[r.status] = out.get(r.status, 0) + 1
        return out

    def coverage(self) -> dict:
        return {"exercised": sorted(self.transitions, key=lambda t: int(t[1:])),
                "total": len(TRANSITIONS),
                "ratio": round(len(self.transitions) / len(TRANSITIONS), 3),
                "transitions": TRANSITIONS}

    def to_dict(self) -> dict:
        return {
            "tool": {"name": "PAWS", "version": __version__,
                     "catalogue_sha256": self.catalogue_sha256},
            "target": {"name": self.target.get("name"), "base_url": self.target.get("base_url")},
            "config": {"label": self.config.label, "harness_mode": self.config.harness_mode,
                       "single_persona": self.config.single_persona,
                       "enabled_oracles": sorted(self.config.enabled_oracles)},
            "started": self.started, "duration_s": round(self.duration_s, 3),
            "owner_override": self.owner_override,
            "summary": {"checks": len(self.results), "findings": len(self.findings),
                        "by_status": self.counts(), "requests": self.total_requests},
            "coverage": self.coverage(),
            "results": [r.to_dict() for r in self.results],
            **self.extra,
        }


def select_checks(catalogue: dict, config: RunConfig) -> list[dict]:
    out = []
    for meta in catalogue["checks"]:
        cat = meta["id"].split("-")[0]
        if config.categories and cat not in config.categories:
            continue
        if config.checks and meta["id"] not in config.checks:
            continue
        out.append(meta)
    return out


def build_harness(config: RunConfig, adapter, profile):
    if config.harness_mode == "browser":
        from .authenticator.browser import BrowserHarness
        return BrowserHarness(adapter, profile, headed=config.headed)
    auth = SoftwareAuthenticator(profile.get("origin", profile["base_url"]),
                                 profile.get("rp_id", "localhost"))
    return ProtocolHarness(adapter, auth)


def run_scan(profile: dict, config: RunConfig, *, owner_override: bool = False,
             progress=None) -> ScanResult:
    catalogue = load_catalogue()
    allow = profile.get("safety", {}).get("allow_hosts", [])
    validate_allow_list(allow, owner_override=owner_override)
    evidence = EvidenceLog()
    transport = Transport(profile["base_url"], allow, evidence)
    adapter = load_adapter(profile, transport)
    harness = build_harness(config, adapter, profile)
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    t0 = time.perf_counter()
    results: list[CheckResult] = []
    try:
        for meta in select_checks(catalogue, config):
            fn = REGISTRY[meta["id"]]
            c0, n0 = time.perf_counter(), evidence.request_count
            adapter.reset()
            harness.reset()
            world = World(adapter, harness, single_persona=config.single_persona)
            ctx = CheckContext(meta, world, adapter, harness, config)
            status, conf, err = "ERROR", None, None
            try:
                fn(ctx)
                v = judge(ctx.observations, config.enabled_oracles)
                status, conf = v.status, v.confidence
                if v.reason:
                    ctx.note(v.reason)
            except Unsupported as exc:
                status, err = "N/A", f"target lacks capability: {exc}"
            except HarnessUnsupported as exc:
                status, err = "NOT_EXECUTABLE", str(exc)
            except CeremonyFailed as exc:
                status, err = "ERROR", f"precondition failed - {exc}"
            except Exception as exc:  # noqa: BLE001 - one broken check must not stop the scan
                status, err = "ERROR", f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=4)}"
            res = CheckResult(meta["id"], meta["title"], meta["id"].split("-")[0], status, conf,
                              ctx.observations, ctx.notes, world.describe(),
                              time.perf_counter() - c0, evidence.request_count - n0, meta, err)
            results.append(res)
            if progress:
                progress(res)
    finally:
        harness.close()
        transport.close()
    return ScanResult(profile, config, started, time.perf_counter() - t0, results,
                      set(adapter.transitions_exercised), catalogue_hash(), owner_override,
                      evidence.request_count)
