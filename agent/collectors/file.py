"""Detects file changes in watched folders."""

import logging
import os
import stat
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from agent.util import FileHasher, clean_text

log = logging.getLogger(__name__)

# Writing one file causes many notifications. Wait until it has been quiet this long, so
# that there is one event with the hash of the finished file, but never wait forever.
SETTLE_SECONDS = 1.0
MAX_WAIT_SECONDS = 10.0

EXECUTABLE_SUFFIXES = frozenset(
    ".exe .dll .scr .com .sys .cpl .msi .ps1 .bat .cmd .vbs .vbe .js .jse .wsf .hta .jar".split()
)
EXECUTABLE_MAGIC = (b"MZ", b"\x7fELF")


def is_executable(path: str) -> bool:
    """Recognise programs and scripts by extension, or by content if they were renamed."""
    if Path(path).suffix.lower() in EXECUTABLE_SUFFIXES:
        return True
    try:
        with open(path, "rb") as file:
            return file.read(4).startswith(EXECUTABLE_MAGIC)
    except (OSError, ValueError):
        return False


def _normal(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(path))


@dataclass
class _Pending:
    first: float
    last: float
    actions: list[str] = field(default_factory=list)


class _Handler(FileSystemEventHandler):
    def __init__(self, record: Callable[[str, str], None]) -> None:
        self._record = record

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        source = os.fsdecode(event.src_path)
        if event.event_type == "created":
            self._record(source, "create")
        elif event.event_type == "modified":
            self._record(source, "modify")
        elif event.event_type == "deleted":
            self._record(source, "delete")
        elif event.event_type == "moved":
            # Browsers download to a temporary name and then rename the file.
            self._record(source, "delete")
            self._record(os.fsdecode(event.dest_path), "create")


class FileCollector:
    """Reports files created, modified or deleted under the given folders."""

    event_type = "file"

    def __init__(
        self,
        folders: Iterable[Path],
        ignore: Iterable[Path] = (),
        ignore_folders: Iterable[Path] = (),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # The agent's own log must be ignored: each event written to a watched folder
        # would otherwise cause the next one, forever.
        self._ignore = {_normal(path) for path in ignore}
        # Also the agent's own folders, such as quarantine, wherever they are.
        self._ignore_folders = tuple(_normal(folder) + os.sep for folder in ignore_folders)
        self._clock = clock
        self._hasher = FileHasher()
        self._lock = threading.Lock()
        self._pending: dict[str, _Pending] = {}
        self._observer = Observer()
        for folder in dict.fromkeys(Path(f).resolve() for f in folders):
            if folder.is_dir():
                self._observer.schedule(_Handler(self.record), str(folder), recursive=True)
            else:
                log.warning("cannot watch %s: not a folder", folder)
        self._observer.start()

    def close(self) -> None:
        self._observer.stop()
        self._observer.join()

    def record(self, path: str, action: str) -> None:
        """Note one change. Called from the watcher threads."""
        normal = _normal(path)
        if normal in self._ignore or normal.startswith(self._ignore_folders):
            return
        now = self._clock()
        with self._lock:
            pending = self._pending.setdefault(path, _Pending(now, now))
            pending.last = now
            last_action = pending.actions[-1] if pending.actions else None
            if action == last_action or (last_action == "create" and action == "modify"):
                return
            pending.actions.append(action)

    def poll(self) -> list[dict[str, Any]]:
        now = self._clock()
        with self._lock:
            ready = {
                path: pending
                for path, pending in self._pending.items()
                if now - pending.last >= SETTLE_SECONDS or now - pending.first >= MAX_WAIT_SECONDS
            }
            for path in ready:
                del self._pending[path]
        events = []
        for path, pending in ready.items():
            for action in pending.actions:
                data = self._describe(path, action)
                if data:
                    events.append(data)
        return events

    def _describe(self, path: str, action: str) -> dict[str, Any] | None:
        size = sha256 = None
        if action != "delete":
            try:
                info = os.stat(path)
                if stat.S_ISDIR(info.st_mode):
                    return None
                if stat.S_ISREG(info.st_mode):
                    size = info.st_size
                    sha256 = self._hasher.sha256(path) if is_executable(path) else None
            except (OSError, ValueError):
                pass  # already gone: the change still happened
        return {
            "path": clean_text(path),
            "action": action,
            "sha256": sha256,
            "size": size,
            "process_name": None,  # the system does not say which process did it
        }
