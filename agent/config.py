"""Agent settings, read from an optional TOML file."""

import re
import socket
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from agent.util import startup_folders
from common.schema import HostId


def default_host_id() -> str:
    """The computer name, limited to the characters the event schema allows."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:128] or "unknown-host"


def default_watch_paths() -> list[Path]:
    """Folders where malware commonly lands: Downloads, Temp and Startup."""
    paths = [Path.home() / "Downloads", Path(tempfile.gettempdir())]
    if sys.platform == "win32":
        paths += startup_folders()
    return paths


def _check_url(value: str) -> str:
    url = urlsplit(value)
    if url.scheme not in ("http", "https") or not url.hostname or url.path not in ("", "/"):
        raise ValueError("must look like http://192.168.56.1:8000")
    _ = url.port  # raises ValueError if it is not a valid port
    return value


class AgentConfig(BaseModel):
    # Reject unknown settings so that a typo cannot be silently ignored.
    model_config = ConfigDict(extra="forbid", frozen=True)

    host_id: HostId = Field(default_factory=default_host_id)
    # None keeps events on this computer only.
    server_url: Annotated[str, AfterValidator(_check_url)] | None = None
    host_key_path: Path = Path("host.key")
    log_path: Path = Path("logs/events.jsonl")
    poll_interval: Annotated[float, Field(ge=0.1, le=60)] = 0.5
    persistence_interval: Annotated[float, Field(ge=1, le=3600)] = 10
    watch_paths: list[Path] = Field(default_factory=default_watch_paths)
    # dry_run only reports what an action would do. "enabled" really does it.
    response_mode: Literal["dry_run", "enabled"] = "dry_run"
    quarantine_path: Path = Path("quarantine")
    # Remembers handled commands and the firewall settings from before an isolation.
    state_path: Path = Path("state")
    # Get a new signing key from the server this often. 0 turns rotation off.
    key_rotation_days: Annotated[float, Field(ge=0, le=365)] = 7


def load_config(path: Path | None) -> AgentConfig:
    """Load settings from a file, or use the defaults if no file is given."""
    if path is None:
        return AgentConfig()
    with open(path, "rb") as file:
        return AgentConfig.model_validate(tomllib.load(file))
