"""Create sealed blind variants - TO BE RUN BY A THIRD PARTY (e.g. supervisor).

    python -m evaluation.blind.seal --n 5 --out evaluation/blind/sealed --key-out ~/blind_key.json

Produces, for each variant BLIND-i:
  * ``BLIND-i.flags.enc`` - the seeded weakness IDs, encrypted (Fernet/AES)
  * ``manifest.json``     - a SHA-256 commitment per variant: H(salt || flags)

and, **kept private by the third party**, ``blind_key.json`` containing the
Fernet key plus each variant's salt and plaintext flags.

Protocol (proposal §8.1, §8.7 internal validity):
 1. Third party seals; commits manifest.json to the repo (timestamped).
 2. The researcher runs the experiment; PasskeyBank decrypts the flags only
    in its own process, given the key via PAWS_BLIND_KEY (typed in by the
    third party or set by them in CI). PAWS itself never sees them.
 3. Researcher locks results (``run_experiment`` writes results.sha256).
 4. Third party hands over blind_key.json; ``reveal.py`` checks every
    commitment, so the ground truth cannot have been changed after the runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import secrets
from pathlib import Path

from cryptography.fernet import Fernet

from passkeybank.flags import ALL_FLAGS


def commitment(salt: str, flags: list[str]) -> str:
    return hashlib.sha256((salt + "|" + ",".join(sorted(flags))).encode()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--min", type=int, default=0, help="min weaknesses per variant (0 = may be secure)")
    ap.add_argument("--max", type=int, default=3)
    ap.add_argument("--out", default="evaluation/blind/sealed")
    ap.add_argument("--key-out", default="blind_key.json")
    a = ap.parse_args()
    rng = random.SystemRandom()
    key = Fernet.generate_key()
    f = Fernet(key)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest, private = {}, {"fernet_key": key.decode(), "variants": {}}
    for i in range(1, a.n + 1):
        vid = f"BLIND-{i}"
        flags = sorted(rng.sample(ALL_FLAGS, rng.randint(a.min, a.max)))
        salt = secrets.token_hex(16)
        (out / f"{vid}.flags.enc").write_bytes(f.encrypt(json.dumps({"flags": flags}).encode()))
        manifest[vid] = commitment(salt, flags)
        private["variants"][vid] = {"salt": salt, "flags": flags}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    Path(a.key_out).write_text(json.dumps(private, indent=2))
    print(f"sealed {a.n} variants in {out}; PRIVATE key file -> {a.key_out}")
    print("Give the researcher ONLY the sealed directory. For the runs, provide the key as:")
    print(f"  export PAWS_BLIND_KEY={key.decode()}")


if __name__ == "__main__":
    main()
