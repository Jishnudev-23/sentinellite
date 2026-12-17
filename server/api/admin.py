"""Routes used by people and the dashboard: /hosts and /events."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from server.api.deps import Database, require_admin
from server.models import Host, StoredEvent

# The agent reports at least every 30 seconds, so this allows for two lost reports.
ONLINE_FOR = timedelta(seconds=100)

router = APIRouter(dependencies=[Depends(require_admin)])


class HostOut(BaseModel):
    # The signing key is left out on purpose.
    host_id: str
    agent_version: str
    enrolled_at: datetime
    last_seen: datetime
    online: bool


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    host_id: str
    timestamp: datetime
    received_at: datetime
    event_type: str
    agent_version: str
    data: dict[str, Any]


@router.get("/hosts")
def list_hosts(session: Database) -> list[HostOut]:
    hosts = session.scalars(select(Host).order_by(Host.host_id))
    now = datetime.now(UTC)
    return [
        HostOut(
            host_id=host.host_id,
            agent_version=host.agent_version,
            enrolled_at=host.enrolled_at,
            last_seen=host.last_seen,
            # Decided here, because the viewer's clock may be wrong.
            online=host.key is not None and now - host.last_seen < ONLINE_FOR,
        )
        for host in hosts
    ]


@router.delete("/hosts/{host_id}/key", status_code=204)
def revoke_key(host_id: str, session: Database) -> None:
    """Stop accepting a host's events until it enrolls again. Its events are kept."""
    host = session.get(Host, host_id)
    if host is None:
        raise HTTPException(404, "unknown host")
    host.key = None
    session.commit()


@router.get("/events")
def list_events(
    session: Database,
    host_id: str | None = None,
    event_type: Literal["process", "file", "persistence", "network"] | None = None,
    before_id: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[EventOut]:
    """Newest first. For the next page, pass the last id as before_id."""
    query = select(StoredEvent).order_by(StoredEvent.id.desc()).limit(limit)
    if host_id is not None:
        query = query.where(StoredEvent.host_id == host_id)
    if event_type is not None:
        query = query.where(StoredEvent.event_type == event_type)
    if before_id is not None:
        query = query.where(StoredEvent.id < before_id)
    return [EventOut.model_validate(event) for event in session.scalars(query)]
