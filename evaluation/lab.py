"""Start disposable PasskeyBank instances for experiments and tests.

Each variant runs in its own process on a free port, from a clean in-memory
database - "every tool runs against every variant from a clean container
state" (proposal §8.2), without needing Docker.
"""
from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PasskeyBankServer:
    def __init__(self, flags: list[str] | tuple[str, ...] = (), port: int | None = None,
                 app: str = "passkeybank", flags_file: str | None = None,
                 host: str = "127.0.0.1", health: str | None = None) -> None:
        self.flags = list(flags)
        self.flags_file = flags_file
        self.host = host
        self.health = health or ("/_lab/health" if app == "passkeybank" else "/healthz")
        self.port = port or free_port()
        self.app = app
        self.proc: subprocess.Popen | None = None

    @property
    def base_url(self) -> str:
        return f"http://localhost:{self.port}"

    def __enter__(self) -> "PasskeyBankServer":
        env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
        cmd = [sys.executable, "-m", self.app, "--port", str(self.port), "--quiet",
               "--host", self.host]
        if self.app == "passkeybank":
            cmd += ["--flags", ",".join(self.flags)]
            if self.flags_file:
                cmd += ["--flags-file", self.flags_file]
        self.proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        deadline = time.time() + 15
        health = self.health
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.app} exited: {self.proc.stderr.read().decode()[-800:]}")
            try:
                if httpx.get(self.base_url + health, timeout=0.5, trust_env=False).status_code == 200:
                    return self
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        self.__exit__(None, None, None)
        raise RuntimeError(f"{self.app} did not start on port {self.port}")

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
