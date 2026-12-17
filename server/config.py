"""Server settings, read from environment variables."""

import os
from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    # hide_input keeps a rejected key out of the error message.
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    enroll_key: str = Field(min_length=32, repr=False)
    admin_key: str = Field(min_length=32, repr=False)
    database_url: str = "sqlite:///sentinel.db"


def load_settings(env: Mapping[str, str] = os.environ) -> Settings:
    """Read SENTINEL_ENROLL_KEY, SENTINEL_ADMIN_KEY and SENTINEL_DATABASE_URL."""
    names = {name: f"SENTINEL_{name.upper()}" for name in Settings.model_fields}
    return Settings.model_validate({n: env[var] for n, var in names.items() if env.get(var)})
