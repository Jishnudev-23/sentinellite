"""Event schema shared by the agent and the server.

The written contract is docs/event-schema.md. Change both together.
"""

import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    IPvAnyAddress,
    TypeAdapter,
)

_ISO8601 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})")


def _require_iso8601(value: Any) -> Any:
    # Pydantic would otherwise accept Unix timestamps and other loose forms.
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and _ISO8601.fullmatch(value):
        return value
    raise ValueError("timestamp must be an ISO 8601 string with a UTC offset")


def _require_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be in UTC")
    return value.astimezone(UTC)


UtcTimestamp = Annotated[datetime, BeforeValidator(_require_iso8601), AfterValidator(_require_utc)]
Pid = Annotated[int, Field(strict=True, ge=0, le=2**32 - 1)]
Port = Annotated[int, Field(strict=True, ge=1, le=65535)]
FileSize = Annotated[int, Field(strict=True, ge=0)]
HostId = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")]
AgentVersion = Annotated[str, Field(pattern=r"^\d{1,5}\.\d{1,5}\.\d{1,5}$")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Name = Annotated[str, Field(min_length=1, max_length=1024)]
LongText = Annotated[str, Field(max_length=32768)]
PathText = Annotated[str, Field(min_length=1, max_length=32768)]


class _Model(BaseModel):
    # Events are evidence: reject unknown fields and do not allow edits.
    model_config = ConfigDict(extra="forbid", frozen=True)


# A field typed "X | None" has no default on purpose. A collector that cannot
# read a value must say so with null instead of leaving the field out.


class ProcessData(_Model):
    pid: Pid
    ppid: Pid | None
    name: Name
    exe_path: PathText | None
    cmdline: LongText | None
    user: Name | None
    sha256: Sha256 | None
    parent_name: Name | None


class FileData(_Model):
    path: PathText
    action: Literal["create", "modify", "delete"]
    sha256: Sha256 | None
    size: FileSize | None
    process_name: Name | None


class PersistenceData(_Model):
    mechanism: Literal[
        "run_key", "logon_setting", "startup_folder", "scheduled_task", "cron", "systemd"
    ]
    location: PathText
    value: LongText | None
    process_name: Name | None


class NetworkData(_Model):
    pid: Pid | None
    process_name: Name | None
    local_addr: IPvAnyAddress
    remote_addr: IPvAnyAddress
    remote_port: Port
    protocol: Literal["tcp", "udp"]
    direction: Literal["outbound", "inbound"]


class _EventBase(_Model):
    event_id: UUID
    host_id: HostId
    timestamp: UtcTimestamp
    agent_version: AgentVersion


class ProcessEvent(_EventBase):
    event_type: Literal["process"]
    data: ProcessData


class FileEvent(_EventBase):
    event_type: Literal["file"]
    data: FileData


class PersistenceEvent(_EventBase):
    event_type: Literal["persistence"]
    data: PersistenceData


class NetworkEvent(_EventBase):
    event_type: Literal["network"]
    data: NetworkData


Event = Annotated[
    ProcessEvent | FileEvent | PersistenceEvent | NetworkEvent,
    Field(discriminator="event_type"),
]
_adapter: TypeAdapter[Event] = TypeAdapter(Event)


def parse_event(raw: dict[str, Any] | str | bytes) -> Event:
    """Validate a decoded dict or a JSON document.

    Raises pydantic.ValidationError if it does not match the schema.
    """
    if isinstance(raw, (str, bytes)):
        return _adapter.validate_json(raw)
    return _adapter.validate_python(raw)


def new_event(event_type: str, host_id: str, agent_version: str, data: dict[str, Any]) -> Event:
    """Build a validated event with a fresh id and the current UTC time."""
    return parse_event(
        {
            "event_id": uuid4(),
            "host_id": host_id,
            "timestamp": datetime.now(UTC),
            "event_type": event_type,
            "data": data,
            "agent_version": agent_version,
        }
    )
