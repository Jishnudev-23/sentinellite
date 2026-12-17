"""Appends events to a local file, one JSON document per line."""

import threading
from pathlib import Path

from common.schema import Event


class EventLog:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()  # collectors write from their own threads
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, events: list[Event]) -> None:
        if not events:
            return
        with self._lock, open(self._path, "a", encoding="utf-8", newline="\n") as file:
            file.writelines(event.model_dump_json() + "\n" for event in events)
