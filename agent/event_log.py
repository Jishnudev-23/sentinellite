"""The local event log, one JSON document per line. It is also the queue for the server.

A small file next to the log remembers how much of it the server has received, so events
survive server outages and agent restarts.
"""

import os
import threading
from pathlib import Path

from common.schema import Event

# Once everything is sent, a log larger than this is emptied. The server has the events.
MAX_SENT_LOG_BYTES = 20 * 1024 * 1024


class EventLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.position_path = path.with_name(path.name + ".sent")
        self._temporary_path = path.with_name(path.name + ".sent.tmp")
        self._lock = threading.Lock()  # collectors and the sender use their own threads
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        self._end_last_line()
        self._position = self._load_position()

    def files(self) -> list[Path]:
        """Every file this class writes."""
        return [self.path, self.position_path, self._temporary_path]

    def _end_last_line(self) -> None:
        """After a crash in the middle of a line, keep the next event off that line."""
        with open(self.path, "rb+") as file:
            if file.seek(0, os.SEEK_END):
                file.seek(-1, os.SEEK_END)
                if file.read(1) != b"\n":
                    file.write(b"\n")

    def _load_position(self) -> int:
        try:
            position = int(self.position_path.read_text("ascii"))
        except (OSError, ValueError):
            return 0  # sending again is harmless, the server ignores repeats
        return position if 0 <= position <= self.path.stat().st_size else 0

    def write(self, events: list[Event]) -> None:
        if not events:
            return
        lines = "".join(event.model_dump_json() + "\n" for event in events)
        with self._lock, open(self.path, "ab") as file:
            file.write(lines.encode())

    def unsent(self, max_events: int, max_bytes: int) -> tuple[list[bytes], int]:
        """Return the next unsent lines and the position after them, for mark_sent."""
        lines: list[bytes] = []
        with self._lock, open(self.path, "rb") as file:
            if self._position > file.seek(0, os.SEEK_END):
                self._position = 0  # somebody emptied the log
            position = file.seek(self._position)
            size = 0
            while len(lines) < max_events:
                line = file.readline()
                if not line.endswith(b"\n") or (lines and size + len(line) > max_bytes):
                    break
                lines.append(line.rstrip())
                size += len(line)
                position += len(line)
        return lines, position

    def mark_sent(self, position: int) -> None:
        with self._lock:
            size = self.path.stat().st_size
            if position == size and size > MAX_SENT_LOG_BYTES:
                os.truncate(self.path, 0)
                position = 0
            self._temporary_path.write_text(str(position), "ascii")
            os.replace(self._temporary_path, self.position_path)
            self._position = position
