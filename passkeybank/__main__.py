"""Run PasskeyBank.

    python -m passkeybank                          # secure baseline on :8080
    python -m passkeybank --flags CL-02,AZ-01      # two seeded weaknesses
    python -m passkeybank --flags ALL --show-flags # every weakness, banner in UI
    PASSKEYBANK_FLAGS=SE-02 python -m passkeybank  # via environment
"""
from __future__ import annotations

import argparse
import logging
import os

from .app import create_app
from .flags import FLAGS, parse_flags


def main() -> None:
    ap = argparse.ArgumentParser(prog="passkeybank", description="PasskeyBank lab testbed")
    ap.add_argument("--host", default=os.environ.get("PASSKEYBANK_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PASSKEYBANK_PORT", "8080")))
    ap.add_argument("--flags", default=os.environ.get("PASSKEYBANK_FLAGS", ""),
                    help="comma-separated weakness IDs to switch ON, or ALL")
    ap.add_argument("--flags-file", help="encrypted blind-variant file (evaluation/blind)")
    ap.add_argument("--flags-key-env", default="PAWS_BLIND_KEY",
                    help="environment variable holding the blind-variant key")
    ap.add_argument("--origin", default=os.environ.get("PASSKEYBANK_ORIGIN"),
                    help="expected WebAuthn origin (default http://localhost:<port>)")
    ap.add_argument("--db", default=os.environ.get("PASSKEYBANK_DB", ":memory:"))
    ap.add_argument("--show-flags", action="store_true",
                    default=os.environ.get("PASSKEYBANK_SHOW_FLAGS") == "1",
                    help="show active flags in the UI banner (demo only)")
    ap.add_argument("--list-flags", action="store_true", help="print all flags and exit")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    if args.list_flags:
        for fid, (secure, vuln) in FLAGS.items():
            print(f"{fid}  secure: {secure}\n       vulnerable: {vuln}")
        return

    flags = parse_flags(args.flags)
    blind = False
    if args.flags_file:
        from cryptography.fernet import Fernet
        key = os.environ.get(args.flags_key_env)
        if not key:
            raise SystemExit(f"{args.flags_key_env} is not set - ask the third party for the key")
        with open(args.flags_file, "rb") as fh:
            payload = Fernet(key.encode()).decrypt(fh.read())
        import json as _json
        flags = parse_flags(_json.loads(payload)["flags"])
        blind = True
    app = create_app(flags, port=args.port, origin=args.origin, db_path=args.db,
                     show_flags=args.show_flags)
    if args.quiet:
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
    shown = "BLIND VARIANT (hidden)" if blind else (", ".join(sorted(flags)) or "none - secure baseline")
    print(f"PasskeyBank on http://localhost:{args.port}  (seeded weaknesses: {shown})", flush=True)
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
