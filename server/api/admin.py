"""Routes used by people and the dashboard: hosts, baselines and events."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from server.api.deps import Database, require_admin
from server.engine import anomaly
from server.models import Baseline, Host, StoredEvent
from server.ratelimit import limit

# The agent reports at least every 30 seconds, so this allows for two lost reports.
ONLINE_FOR = timedelta(seconds=100)

router = APIRouter(dependencies=[Depends(limit("admin")), Depends(require_admin)])


class HostOut(BaseModel):
    # The signing keys are left out on purpose.
    host_id: str
    agent_version: str
    enrolled_at: datetime
    last_seen: datetime
    online: bool
    # verified, differs (from the server's copy of the agent) or unknown
    integrity: str
    response_mode: str | None
    isolated: bool | None
    baseline_trained_at: datetime | None
    baseline_minutes: int | None


class BaselineOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    host_id: str
    trained_at: datetime
    start: datetime
    end: datetime
    minutes: int
    threshold: float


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


def integrity(host: Host, expected: set[str]) -> str:
    if host.agent_hash is None:
        return "unknown"
    return "verified" if host.agent_hash in expected else "differs"


@router.get("/hosts")
def list_hosts(request: Request, session: Database) -> list[HostOut]:
    hosts = session.scalars(select(Host).order_by(Host.host_id))
    baselines = {b.host_id: b for b in session.scalars(select(Baseline))}
    now = datetime.now(UTC)
    result = []
    for host in hosts:
        baseline = baselines.get(host.host_id)
        result.append(
            HostOut(
                host_id=host.host_id,
                agent_version=host.agent_version,
                enrolled_at=host.enrolled_at,
                last_seen=host.last_seen,
                # Decided here, because the viewer's clock may be wrong.
                online=host.key is not None and now - host.last_seen < ONLINE_FOR,
                integrity=integrity(host, request.app.state.agent_hashes),
                response_mode=host.response_mode,
                isolated=host.isolated,
                baseline_trained_at=baseline.trained_at if baseline else None,
                baseline_minutes=baseline.minutes if baseline else None,
            )
        )
    return result


@router.delete("/hosts/{host_id}/key", status_code=204)
def revoke_key(host_id: str, session: Database) -> None:
    """Stop accepting a host's events until it enrolls again. Its events are kept."""
    host = session.get(Host, host_id)
    if host is None:
        raise HTTPException(404, "unknown host")
    host.key = host.next_key = None
    session.commit()


@router.post("/hosts/{host_id}/baseline", status_code=201)
def train_baseline(
    host_id: str,
    request: Request,
    session: Database,
    hours: Annotated[int, Query(ge=1, le=168)] = 24,
) -> BaselineOut:
    """Train the host's anomaly model on its last `hours` of events, taken to be normal."""
    if session.get(Host, host_id) is None:
        raise HTTPException(404, "unknown host")
    end = datetime.now(UTC)
    start = end - timedelta(hours=hours)
    rows = session.execute(
        select(StoredEvent.timestamp, StoredEvent.event_type, StoredEvent.data).where(
            StoredEvent.host_id == host_id, StoredEvent.timestamp >= start
        )
    ).all()
    minutes = anomaly.minute_counts((row.timestamp, row.event_type, row.data) for row in rows)
    try:
        model = anomaly.train(minutes)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    baseline = session.get(Baseline, host_id) or Baseline(host_id=host_id)
    baseline.trained_at = end
    baseline.start = min(row.timestamp for row in rows)
    baseline.end = max(row.timestamp for row in rows)
    baseline.minutes = len(minutes)
    baseline.threshold = model["threshold"]
    baseline.model = model
    session.add(baseline)
    session.commit()
    request.app.state.anomaly.set_model(host_id, model)
    return BaselineOut.model_validate(baseline)


@router.delete("/hosts/{host_id}/baseline", status_code=204)
def delete_baseline(host_id: str, request: Request, session: Database) -> None:
    baseline = session.get(Baseline, host_id)
    if baseline is None:
        raise HTTPException(404, "no baseline for this host")
    session.delete(baseline)
    session.commit()
    request.app.state.anomaly.set_model(host_id, None)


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
