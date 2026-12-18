from __future__ import annotations

import importlib

from .base import TRANSITIONS, TargetAdapter, Unsupported  # noqa: F401


def load_adapter(profile: dict, transport):
    spec = profile.get("adapter", "paws.adapters.base:TargetAdapter")
    mod_name, _, cls_name = spec.partition(":")
    cls = getattr(importlib.import_module(mod_name), cls_name)
    return cls(profile, transport)
