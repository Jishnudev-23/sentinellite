"""Server settings, read from environment variables."""

import os
from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    # hide_input keeps a rejected key out of the error message.
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    enroll_key: str = Field(min_length=32, repr=False)
    admin_key: str = Field(min_length=32, repr=False)
    database_url: str = "sqlite:///sentinel.db"
    rules_dir: Path = Path(__file__).parent.parent / "rules"
    # Let rules that name a response action request it by themselves. The agent still only
    # simulates it unless its own config enables response actions.
    auto_response: bool = True
    # Fingerprints of other agent versions to accept, separated by commas. The server always
    # accepts the agent code that it has itself.
    agent_hashes: str = ""


def load_settings(env: Mapping[str, str] = os.environ) -> Settings:
    """Read each setting from its variable, such as SENTINEL_ENROLL_KEY."""
    names = {name: f"SENTINEL_{name.upper()}" for name in Settings.model_fields}
    return Settings.model_validate({n: env[var] for n, var in names.items() if env.get(var)})
