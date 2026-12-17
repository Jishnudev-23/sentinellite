"""Detects new processes by comparing snapshots of the process list."""

import logging
import shlex
import subprocess  # noqa: S404 - only list2cmdline is used, nothing is run
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

import psutil

from agent.util import FileHasher, clean_text

log = logging.getLogger(__name__)

MAX_NAME = 1024


@dataclass(frozen=True)
class _Known:
    created: float
    name: str


def _read(getter: Callable[[], Any]) -> Any:
    """Read one process attribute, or None if the system will not give it."""
    try:
        return getter()
    except (psutil.Error, OSError):
        return None


def _join(args: list[str] | None) -> str | None:
    if not args:
        return None
    return subprocess.list2cmdline(args) if sys.platform == "win32" else shlex.join(args)


class ProcessCollector:
    """Reports processes that started since the previous poll.

    The first poll records what is already running and reports nothing.
    """

    event_type = "process"

    def __init__(self, list_pids: Callable[[], Iterable[int]] = psutil.pids) -> None:
        self._list_pids = list_pids
        self._hasher = FileHasher()
        self._known: dict[int, _Known] | None = None

    def poll(self) -> list[dict[str, Any]]:
        previous = self._known or {}
        current: dict[int, _Known] = {}
        started: list[psutil.Process] = []

        for pid in self._list_pids():
            try:
                process = psutil.Process(pid)
                created = process.create_time()
                # A pid alone is not enough: the system reuses them.
                if pid in previous and previous[pid].created == created:
                    current[pid] = previous[pid]
                    continue
                name = clean_text(process.name(), MAX_NAME)
            except (psutil.Error, OSError) as error:
                log.debug("pid %s could not be read: %s", pid, error)
                continue
            current[pid] = _Known(created, name or "unknown")
            started.append(process)

        first_poll = self._known is None
        self._known = current
        if first_poll:
            return []
        return [self._describe(process, current, previous) for process in started]

    def _describe(
        self,
        process: psutil.Process,
        current: dict[int, _Known],
        previous: dict[int, _Known],
    ) -> dict[str, Any]:
        me = current[process.pid]
        with process.oneshot():
            ppid = _read(process.ppid)
            exe_path = clean_text(_read(process.exe))
            cmdline = clean_text(_join(_read(process.cmdline)))
            user = clean_text(_read(process.username), MAX_NAME)
        return {
            "pid": process.pid,
            "ppid": ppid,
            "name": me.name,
            "exe_path": exe_path,
            "cmdline": cmdline,
            "user": user,
            "sha256": self._hasher.sha256(exe_path),
            "parent_name": self._parent_name(ppid, me.created, current, previous),
        }

    @staticmethod
    def _parent_name(
        ppid: int | None,
        child_created: float,
        current: dict[int, _Known],
        previous: dict[int, _Known],
    ) -> str | None:
        """Name the parent, even if it has exited since the previous poll.

        A parent cannot be younger than its child. If it looks younger, its pid was
        reused by an unrelated process, and naming that one would be wrong.
        """
        if ppid is None:
            return None
        for snapshot in (current, previous):
            parent = snapshot.get(ppid)
            if parent and parent.created <= child_created:
                return parent.name
        return None
