"""A controllable clock.

In lab mode the testbed exposes ``POST /_lab/clock/advance`` so that tests of
expiry rules (challenge TTL, idle/absolute session timeouts, recovery token
lifetime) run in milliseconds instead of hours. This is a *test fixture*, the
same idea as freezegun / a mock clock in unit tests; it never reveals which
weaknesses are seeded.
"""
from __future__ import annotations

import threading
import time


class LabClock:
    def __init__(self) -> None:
        self._offset = 0.0
        self._lock = threading.Lock()

    def now(self) -> float:
        with self._lock:
            return time.time() + self._offset

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._offset += float(seconds)
            return self._offset

    def reset(self) -> None:
        with self._lock:
            self._offset = 0.0

    @property
    def offset(self) -> float:
        return self._offset
