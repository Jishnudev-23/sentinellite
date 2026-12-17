"""Detects new processes by comparing snapshots of the process list."""

import shlex
import subprocess  # noqa: S404 - only list2cmdline is used, nothing is run
import sys
from collections.abc import Callable
from typing import Any

import psutil

from agent.collectors.process_list import ProcessEntry, list_processes
from agent.util import MAX_NAME, FileHasher, clean_text

Table = dict[int, ProcessEntry]


def _read(process: psutil.Process | None, attribute: str) -> Any:
    """Read one process attribute, or None if the system will not give it."""
    if process is None:
        return None
    try:
        return getattr(process, attribute)()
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

    def __init__(self, snapshot: Callable[[], list[ProcessEntry]] = list_processes) -> None:
        self._snapshot = snapshot
        self._hasher = FileHasher()
        self._known: Table | None = None

    def poll(self) -> list[dict[str, Any]]:
        previous = self._known
        self._known = current = {entry.pid: entry for entry in self._snapshot()}
        if previous is None:
            return []
        # A pid alone is not enough to recognise a process: the system reuses them.
        started = [
            entry
            for pid, entry in current.items()
            if pid not in previous or previous[pid].created != entry.created
        ]
        started.sort(key=lambda entry: entry.created)
        return [self._describe(entry, current, previous) for entry in started]

    def _describe(self, entry: ProcessEntry, current: Table, previous: Table) -> dict[str, Any]:
        try:
            process = psutil.Process(entry.pid)
        except (psutil.Error, OSError):
            process = None  # already gone: still report what the snapshot told us
        exe_path = clean_text(_read(process, "exe"))
        return {
            "pid": entry.pid,
            "ppid": entry.ppid,
            "name": clean_text(entry.name, MAX_NAME) or "unknown",
            "exe_path": exe_path,
            "cmdline": clean_text(_join(_read(process, "cmdline"))),
            "user": clean_text(_read(process, "username"), MAX_NAME),
            "sha256": self._hasher.sha256(exe_path),
            "parent_name": self._parent_name(entry, current, previous),
        }

    @staticmethod
    def _parent_name(child: ProcessEntry, current: Table, previous: Table) -> str | None:
        """Name the parent, even if it has exited since the previous poll.

        A parent cannot be younger than its child. If it looks younger, its pid was
        reused by an unrelated process, and naming that one would be wrong.
        """
        for table in (current, previous):
            parent = table.get(child.ppid)
            if parent and parent.created <= child.created:
                return clean_text(parent.name, MAX_NAME)
        return None
