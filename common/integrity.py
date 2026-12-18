"""A fingerprint of the agent's own code, so that changes to it can be noticed."""

import hashlib
import logging
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger(__name__)

ROOT = Path(__file__).parent.parent
FOLDERS = ("agent", "common")
RECHECK_SECONDS = 60.0


def code_hash(root: Path = ROOT) -> str:
    """SHA-256 over every Python file of the agent, with names, in a fixed order.

    Line endings are made equal first, because git may store files differently on
    Windows and Linux, and that is not a change.
    """
    digest = hashlib.sha256()
    for folder in FOLDERS:
        for path in sorted((root / folder).rglob("*.py")):
            content = path.read_bytes().replace(b"\r\n", b"\n")
            name = path.relative_to(root).as_posix().encode()
            digest.update(name + b"\0" + hashlib.sha256(content).digest())
    return digest.hexdigest()


class CodeWatch:
    """Remembers the fingerprint at start and notices if the files change while running."""

    def __init__(self, root: Path = ROOT, clock: Callable[[], float] = time.monotonic) -> None:
        self._root = root
        self._clock = clock
        self.at_start = code_hash(root)
        self._current = self.at_start
        self._checked = clock()
        self._warned = False

    def current(self) -> str | None:
        """The fingerprint now, recomputed at most once a minute. None if unreadable."""
        if self._clock() - self._checked >= RECHECK_SECONDS:
            self._checked = self._clock()
            try:
                self._current = code_hash(self._root)
            except OSError:
                return None
            if self._current != self.at_start and not self._warned:
                log.error("the agent's own files changed while it was running")
                self._warned = True
        return self._current
