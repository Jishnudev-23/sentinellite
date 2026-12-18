"""Server settings, read from environment variables and the .env file."""

import os
from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    # hide_input keeps a rejected key out of the error message.
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    enroll_key: str = Field(min_length=32, repr=False)
    admin_key: str = Field(min_length=32, repr=False)
    # The address to listen on: this computer only, unless set.
    bind: str = "127.0.0.1"
    database_url: str = "sqlite:///sentinel.db"
    rules_dir: Path = Path(__file__).parent.parent / "rules"
    # Let rules that name a response action request it by themselves. The agent still only
    # simulates it unless its own config enables response actions.
    auto_response: bool = True
    # Fingerprints of other agent versions to accept, separated by commas. The server always
    # accepts the agent code that it has itself.
    agent_hashes: str = ""


def read_env_file(path: Path) -> dict[str, str]:
    """Read NAME=value lines, as Docker Compose does for the same file.

    Only plain values, with or without quotes around them. Nothing in the file is run or expanded.
    """
    values = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        name, separator, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not separator or name.startswith("#"):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[name] = value
    return values


def load_settings(env: Mapping[str, str] = os.environ) -> Settings:
    """Read each setting from its variable, such as SENTINEL_ENROLL_KEY."""
    names = {name: f"SENTINEL_{name.upper()}" for name in Settings.model_fields}
    return Settings.model_validate({n: env[var] for n, var in names.items() if env.get(var)})
