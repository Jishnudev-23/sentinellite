"""Agent settings, read from an optional TOML file."""

import re
import socket
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from agent.util import startup_folders


def default_host_id() -> str:
    """The computer name, limited to the characters the event schema allows."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:128] or "unknown-host"


def default_watch_paths() -> list[Path]:
    """Folders where malware commonly lands: Downloads, Temp and Startup."""
    paths = [Path.home() / "Downloads", Path(tempfile.gettempdir())]
    if sys.platform == "win32":
        paths += startup_folders()
    return paths


class AgentConfig(BaseModel):
    # Reject unknown settings so that a typo cannot be silently ignored.
    model_config = ConfigDict(extra="forbid", frozen=True)

    host_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")] = Field(
        default_factory=default_host_id
    )
    log_path: Path = Path("logs/events.jsonl")
    poll_interval: Annotated[float, Field(ge=0.1, le=60)] = 0.5
    persistence_interval: Annotated[float, Field(ge=1, le=3600)] = 10
    watch_paths: list[Path] = Field(default_factory=default_watch_paths)


def load_config(path: Path | None) -> AgentConfig:
    """Load settings from a file, or use the defaults if no file is given."""
    if path is None:
        return AgentConfig()
    with open(path, "rb") as file:
        return AgentConfig.model_validate(tomllib.load(file))
