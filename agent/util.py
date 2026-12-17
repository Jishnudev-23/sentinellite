"""Small helpers shared by the collectors."""

import hashlib
import os
import stat
from pathlib import Path

MAX_NAME = 1024
MAX_LONG_TEXT = 32768
MAX_HASH_BYTES = 256 * 1024 * 1024

_STARTUP = Path("Microsoft/Windows/Start Menu/Programs/Startup")


def clean_text(value: str | None, limit: int = MAX_LONG_TEXT) -> str | None:
    """Make text safe to store: valid Unicode, limited length, None if empty.

    File names and command lines can hold broken Unicode, which would otherwise
    make the event impossible to save and let a process hide from the log.
    """
    if not value:
        return None
    return value[:limit].encode("utf-8", "replace").decode("utf-8")


def startup_folders() -> list[Path]:
    """Windows Startup folders that exist: the shared one and each readable user's."""
    folders = [Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / _STARTUP]
    try:
        homes = list(Path.home().parent.iterdir())
    except OSError:
        homes = [Path.home()]
    folders += [home / "AppData/Roaming" / _STARTUP for home in homes]
    return [folder for folder in folders if os.path.isdir(folder)]


class FileHasher:
    """SHA-256 of files, remembered until the file's size or time changes."""

    def __init__(self) -> None:
        self._cache: dict[str, tuple[int, int, str]] = {}

    def sha256(self, path: str | None) -> str | None:
        """Return the hash, or None if the file is unreadable or too large."""
        if not path:
            return None
        try:
            info = Path(path).stat()
            cached = self._cache.get(path)
            if cached and cached[:2] == (info.st_size, info.st_mtime_ns):
                return cached[2]
            if info.st_size > MAX_HASH_BYTES or not stat.S_ISREG(info.st_mode):
                return None
            with open(path, "rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
        except (OSError, ValueError):
            return None
        self._cache[path] = (info.st_size, info.st_mtime_ns, digest)
        return digest
