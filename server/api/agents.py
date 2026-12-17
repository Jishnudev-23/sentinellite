"""Routes used by agents: /enroll and /ingest."""

import json
import logging
import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from common.schema import AgentVersion, HostId, parse_event
from server.api.alerts import AlertOut
from server.api.deps import Body, Database, SignedHost, require_enroll_key
from server.models import Alert, Host, StoredEvent

log = logging.getLogger(__name__)
router = APIRouter()

MAX_BATCH = 500


class EnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: HostId
    agent_version: AgentVersion


class EnrollResponse(BaseModel):
    host_key: str


class IngestResponse(BaseModel):
    accepted: int
    duplicates: int
    rejected: int


@router.post("/enroll", status_code=201, dependencies=[Depends(require_enroll_key)])
def enroll(request: EnrollRequest, session: Database) -> EnrollResponse:
    """Register a host and give it its own signing key.

    A host that already has a key is refused. Otherwise anyone with the enrollment key,
    which every endpoint has, could take over another host's identity.
    """
    now = datetime.now(UTC)
    host = session.get(Host, request.host_id)
    if host is None:
        host = Host(host_id=request.host_id, enrolled_at=now)
        session.add(host)
    elif host.key is not None:
        raise HTTPException(409, "host is already enrolled, revoke its key first")
    host.key = secrets.token_hex(32)
    host.agent_version = request.agent_version
    host.enrolled_at = host.last_seen = now
    key = host.key
    try:
        session.commit()
    except IntegrityError as error:  # enrolled by another request at the same moment
        raise HTTPException(409, "host is already enrolled, revoke its key first") from error
    log.info("enrolled %s", request.host_id)
    return EnrollResponse(host_key=key)


@router.post("/ingest")
def ingest(request: Request, body: Body, host: SignedHost, session: Database) -> IngestResponse:
    """Store a batch of events and check them against the rules.

    An empty batch just shows that the agent is alive.
    Sending the same events again is harmless, so an agent can safely retry, and replaying
    a captured payload achieves nothing. Invalid events are counted and left out, because
    refusing the whole batch would make the agent retry it forever.

    The answer does not mention alerts: the sender may be under an attacker's control.
    """
    try:
        raw_events = json.loads(body)["events"]
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise HTTPException(422, 'expected {"events": [...]}') from error
    if not isinstance(raw_events, list) or len(raw_events) > MAX_BATCH:
        raise HTTPException(422, f"events must be a list of at most {MAX_BATCH}")

    now = datetime.now(UTC)
    rejected = 0
    events = {}
    for raw in raw_events:
        try:
            event = parse_event(json.dumps(raw))
        except ValidationError:
            rejected += 1
            continue
        if event.host_id != host.host_id:  # a host may only speak for itself
            rejected += 1
            continue
        events[str(event.event_id)] = event

    known = set(
        session.scalars(
            select(StoredEvent.event_id).where(
                StoredEvent.host_id == host.host_id, StoredEvent.event_id.in_(events)
            )
        )
    )
    new = [event for event_id, event in events.items() if event_id not in known]
    rows = [
        StoredEvent(
            event_id=str(event.event_id),
            host_id=event.host_id,
            timestamp=event.timestamp,
            received_at=now,
            event_type=event.event_type,
            agent_version=event.agent_version,
            data=event.data.model_dump(mode="json"),
        )
        for event in new
    ]
    session.add_all(rows)
    alerts = []
    for row in rows:
        for rule in request.app.state.detector.check(
            host.host_id, row.event_type, row.timestamp, row.data
        ):
            log.info("alert %s on %s: %s", rule.id, host.host_id, rule.title)
            alerts.append(
                Alert(
                    created_at=now,
                    host_id=host.host_id,
                    event=row,
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    techniques=rule.techniques,
                )
            )
    session.add_all(alerts)
    host.last_seen = now
    if new:
        host.agent_version = new[-1].agent_version
    if rejected:
        log.warning("rejected %d invalid events from %s", rejected, host.host_id)
    duplicates = len(raw_events) - rejected - len(new)
    try:
        session.commit()
    except IntegrityError as error:  # the same batch arrived twice at once
        raise HTTPException(503, "busy, try again") from error
    for alert in alerts:  # only now that they are safely stored
        message = AlertOut.model_validate(alert).model_dump(mode="json")
        request.app.state.broadcaster.publish({"type": "alert", "alert": message})
    return IngestResponse(accepted=len(new), duplicates=duplicates, rejected=rejected)
