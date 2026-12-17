"""Dashboard logins. Kept in memory, so restarting the server logs everyone out."""

import hashlib
import secrets
import threading
import time
from collections.abc import Callable

COOKIE = "sentinel_session"
LIFETIME_SECONDS = 12 * 60 * 60


def _digest(token: str) -> str:
    # Looking up a hash, not the token itself, makes timing differences useless.
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


class Sessions:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._expiry: dict[str, float] = {}
        self._lock = threading.Lock()

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._expiry = {t: end for t, end in self._expiry.items() if end > now}
            self._expiry[_digest(token)] = now + LIFETIME_SECONDS
        return token

    def is_valid(self, token: str | None) -> bool:
        if not token:
            return False
        with self._lock:
            return self._expiry.get(_digest(token), 0) > self._clock()

    def remove(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._expiry.pop(_digest(token), None)
