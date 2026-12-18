"""Limits how often one caller may use the server, to slow down guessing and flooding."""

import math
import threading
import time
from collections.abc import Callable

from fastapi import HTTPException, Request

from common.signing import HOST_HEADER

MAX_CALLERS = 10_000


class RateLimiter:
    """A token bucket per caller: `burst` requests at once, then `per_second` on average."""

    def __init__(
        self, per_second: float, burst: int, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.per_second = per_second
        self.burst = burst
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def wait_needed(self, caller: str) -> float:
        """Take one token. Returns 0 if allowed, otherwise the seconds until it would be."""
        now = self._clock()
        with self._lock:
            tokens, last = self._buckets.get(caller, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.per_second)
            if tokens < 1:
                self._buckets[caller] = (tokens, now)
                return (1 - tokens) / self.per_second
            self._buckets[caller] = (tokens - 1, now)
            if len(self._buckets) > MAX_CALLERS:
                self._forget_idle(now)
        return 0.0

    def _forget_idle(self, now: float) -> None:
        """Callers whose bucket has refilled are the same as new ones, so drop them."""
        full = now - self.burst / self.per_second
        self._buckets = {k: v for k, v in self._buckets.items() if v[1] > full}


# name: (requests per second, burst)
LIMITS = {
    "login": (0.1, 5),  # someone guessing the admin key gets 5 tries, then one per 10 seconds
    "enroll": (0.2, 10),
    "agent": (5.0, 60),
    "admin": (30.0, 300),
}


def make_limiters() -> dict[str, RateLimiter]:
    return {name: RateLimiter(*limit) for name, limit in LIMITS.items()}


def limit(name: str) -> Callable[[Request], None]:
    """A route dependency that answers 429 when the caller is over the limit."""

    def check(request: Request) -> None:
        caller = request.client.host if request.client else "unknown"
        if name == "agent":  # several agents may share an address, for example behind NAT
            caller += " " + request.headers.get(HOST_HEADER, "")[:128]
        wait = request.app.state.limiters[name].wait_needed(caller)
        if wait:
            raise HTTPException(
                429, "too many requests", headers={"Retry-After": str(math.ceil(wait))}
            )

    return check
