"""Thread-safe sliding-window IP rate limiter for login endpoints (F5)."""

from __future__ import annotations

import math
import threading
import time
from collections import deque


class SlidingWindowRateLimiter:
    """Limits failed login attempts per client IP within a rolling time window."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 900) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        dq = self._hits.setdefault(key, deque())
        cutoff = now - self.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        return dq

    def check_blocked(self, key: str) -> tuple[bool, int]:
        """Return (is_blocked, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            if len(dq) >= self.max_attempts:
                retry = max(1, math.ceil(self.window_seconds - (now - dq[0])))
                return True, retry
            return False, 0

    def record_failure(self, key: str) -> tuple[int, int]:
        """Record a failed attempt for key. Return (count_in_window, retry_after_if_blocked)."""
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            dq.append(now)
            count = len(dq)
            if count >= self.max_attempts:
                retry = max(1, math.ceil(self.window_seconds - (now - dq[0])))
                return count, retry
            return count, 0

    def reset_key(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


login_ip_limiter = SlidingWindowRateLimiter(max_attempts=10, window_seconds=900)
