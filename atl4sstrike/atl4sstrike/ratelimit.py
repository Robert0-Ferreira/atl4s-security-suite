"""Rate limiting simples por perfil (token bucket com espera)."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, req_per_sec: float):
        self.min_interval = 1.0 / req_per_sec if req_per_sec > 0 else 0.0
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delta = now - self._last
            if delta < self.min_interval:
                time.sleep(self.min_interval - delta)
            self._last = time.monotonic()
