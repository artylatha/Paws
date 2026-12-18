"""Reveal blind variants after results are locked.

    python -m evaluation.blind.reveal --key blind_key.json --sealed evaluation/blind/sealed

Verifies every SHA-256 commitment in manifest.json against the third party's
key file and writes ``revealed.json`` (variant -> flags) for scoring.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .seal import commitment


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True)
    ap.add_argument("--sealed", default="evaluation/blind/sealed")
    a = ap.parse_args()
    sealed = Path(a.sealed)
    manifest = json.loads((sealed / "manifest.json").read_text())
    private = json.loads(Path(a.key).read_text())
    revealed, ok = {}, True
    for vid, digest in manifest.items():
        v = private["variants"][vid]
        good = commitment(v["salt"], v["flags"]) == digest
        ok &= good
        revealed[vid] = v["flags"]
        print(f"{vid}: commitment {'OK' if good else 'MISMATCH'} -> {v['flags'] or 'secure (no weakness)'}")
    if not ok:
        raise SystemExit("commitment mismatch: ground truth was altered after sealing")
    (sealed / "revealed.json").write_text(json.dumps(revealed, indent=2))
    print(f"wrote {sealed / 'revealed.json'}")


if __name__ == "__main__":
    main()
