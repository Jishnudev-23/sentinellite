"""Response actions: people request them, agents fetch them and report the results.

The agent asks for its commands with a signed request, and the answer is signed with the
host's key and tied to that request. Someone on the network can therefore neither send the
agent a command of their own nor replay an old one.
"""

import logging
import secrets
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select

from common.schema import HostId, Sha256
from server import evidence
from server.api.deps import Body, Database, SignedHost, require_admin, signed_reply
from server.models import Alert, Command, Evidence, Host
from server.ratelimit import limit

log = logging.getLogger(__name__)

agent_router = APIRouter(dependencies=[Depends(limit("agent"))])
admin_router = APIRouter(dependencies=[Depends(limit("admin")), Depends(require_admin)])

Action = Literal[
    "kill_process", "quarantine_file", "restore_file", "isolate_host", "release_host", "rotate_key"
]
MAX_COMMANDS_AT_ONCE = 10
MAX_RESULTS = 100


class ActionError(ValueError):
    """The action cannot be built from what is known. The message says why."""


class CommandOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    host_id: str
    alert_id: int | None
    action: str
    arguments: dict[str, Any]
    status: str
    detail: str
    requested_by: str
    created_at: datetime
    updated_at: datetime


def build_arguments(
    action: str, alert: Alert | None, item: Command | None = None
) -> dict[str, Any]:
    """What the agent needs to know, taken from the alert's event rather than from the user.

    The process name and the time it was seen let the agent check that a process id has
    not been reused by another program since.
    """
    if action in ("isolate_host", "release_host", "rotate_key"):
        return {}
    if action == "restore_file":
        if item is None or item.action != "quarantine_file" or item.status != "done":
            raise ActionError("choose a file that was quarantined")
        return {"item": item.id}
    if alert is None:
        raise ActionError(f"{action} needs an alert")
    event = alert.event
    data = event.data
    seen_at = event.timestamp.isoformat()
    if action == "kill_process":
        if event.event_type == "process":
            return {
                "pid": data["pid"],
                "name": data["name"],
                "exe_path": data["exe_path"],
                "seen_at": seen_at,
            }
        if event.event_type == "network" and data["pid"] is not None and data["process_name"]:
            return {
                "pid": data["pid"],
                "name": data["process_name"],
                "exe_path": None,
                "seen_at": seen_at,
            }
        raise ActionError("this alert names no process to end")
    if action == "quarantine_file":
        if event.event_type == "file" and data["action"] != "delete":
            return {"path": data["path"], "sha256": data["sha256"]}
        if event.event_type == "process" and data["exe_path"]:
            return {"path": data["exe_path"], "sha256": data["sha256"]}
        raise ActionError("this alert names no file to quarantine")
    raise ActionError(f"unknown action {action}")


def new_command(
    host_id: str, action: str, arguments: dict[str, Any], alert_id: int | None, requested_by: str
) -> Command:
    now = datetime.now(UTC)
    return Command(
        host_id=host_id,
        alert_id=alert_id,
        action=action,
        arguments=arguments,
        status="pending",
        detail="",
        requested_by=requested_by,
        created_at=now,
        updated_at=now,
    )


def publish(request: Request, commands: list[Command]) -> None:
    for command in commands:
        message = CommandOut.model_validate(command).model_dump(mode="json")
        request.app.state.broadcaster.publish({"type": "command", "command": message})


# Agents


class AgentStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    response_mode: Literal["dry_run", "enabled"]
    isolated: bool
    agent_hash: Sha256 | None


class Result(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    status: Literal["dry_run", "done", "refused", "failed"]
    detail: Annotated[str, Field(max_length=2000)]
    sha256: Sha256 | None = None
    size: Annotated[int, Field(ge=0)] | None = None
    stored_as: Annotated[str, Field(max_length=200)] | None = None


class Sync(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AgentStatus
    results: Annotated[list[Result], Field(max_length=MAX_RESULTS)] = []


@agent_router.post("/commands")
def sync_commands(request: Request, body: Body, host: SignedHost, session: Database) -> Response:
    """Take the agent's status and results, and hand it its waiting commands."""
    try:
        sync = Sync.model_validate_json(body)
    except ValidationError as error:
        raise HTTPException(422, "expected {status, results}") from error
    now = datetime.now(UTC)
    hashes = request.app.state.agent_hashes
    if sync.status.agent_hash != host.agent_hash and sync.status.agent_hash not in hashes:
        log.warning("agent code on %s differs from the server's copy", host.host_id)
    host.response_mode = sync.status.response_mode
    host.isolated = sync.status.isolated
    host.agent_hash = sync.status.agent_hash
    host.status_at = host.last_seen = now

    changed = []
    entries = []
    for result in sync.results:
        command = session.get(Command, result.id)
        if command is None or command.host_id != host.host_id or command.status != "sent":
            continue  # not ours, or already answered
        command.status = result.status
        command.detail = result.detail
        command.updated_at = now
        changed.append(command)
        log.info("%s on %s: %s", command.action, host.host_id, result.status)
        if result.status == "done" and command.action in ("quarantine_file", "restore_file"):
            entries.append(_evidence_for(session, command, result))

    waiting = session.scalars(
        select(Command)
        .where(Command.host_id == host.host_id, Command.status == "pending")
        .order_by(Command.id)
        .limit(MAX_COMMANDS_AT_ONCE)
    ).all()
    for command in waiting:
        command.status = "sent"
        command.updated_at = now
        changed.append(command)
    commands = [{"id": c.id, "action": c.action, "arguments": c.arguments} for c in waiting]
    session.commit()
    evidence.record(request.app.state.engine, entries)
    publish(request, changed)
    return signed_reply(request, host, {"commands": commands})


def _evidence_for(session: Database, command: Command, result: Result) -> evidence.Entry:
    if command.action == "quarantine_file":
        kind, path = "quarantined", command.arguments["path"]
        note = f"Moved to the quarantine folder as {result.stored_as}"
    else:
        original = session.get(Command, command.arguments["item"])
        kind, path = "restored", original.arguments["path"] if original else "unknown"
        note = f"Restored from quarantine item {command.arguments['item']}"
    return evidence.Entry(
        command.host_id, kind, path, result.sha256, result.size, command.alert_id, command.id, note
    )


@agent_router.post("/rotate-key")
def rotate_key(request: Request, host: SignedHost, session: Database) -> Response:
    """Give the agent a new key. The old one keeps working until the new one is used."""
    host.next_key = secrets.token_hex(32)
    host.last_seen = datetime.now(UTC)
    key = host.next_key
    session.commit()
    log.info("handed out a new key to %s", host.host_id)
    return signed_reply(request, host, {"host_key": key})


# People


class ActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Action
    alert_id: Annotated[int, Field(ge=1, lt=2**63)] | None = None
    host_id: HostId | None = None
    item: Annotated[int, Field(ge=1, lt=2**63)] | None = None  # for restore_file


@admin_router.post("/actions", status_code=201)
def request_action(wanted: ActionRequest, request: Request, session: Database) -> CommandOut:
    alert = session.get(Alert, wanted.alert_id) if wanted.alert_id else None
    if wanted.alert_id and alert is None:
        raise HTTPException(404, "unknown alert")
    item = session.get(Command, wanted.item) if wanted.item else None
    host_id = alert.host_id if alert else item.host_id if item else wanted.host_id
    if host_id is None or session.get(Host, host_id) is None:
        raise HTTPException(404, "unknown host")
    if item is not None and item.host_id != host_id:
        raise HTTPException(422, "that item belongs to another host")
    try:
        arguments = build_arguments(wanted.action, alert, item)
    except ActionError as error:
        raise HTTPException(422, str(error)) from error
    command = new_command(host_id, wanted.action, arguments, wanted.alert_id, "dashboard")
    session.add(command)
    session.commit()
    log.info("%s requested for %s", wanted.action, host_id)
    publish(request, [command])
    return CommandOut.model_validate(command)


@admin_router.get("/actions")
def list_actions(
    session: Database,
    host_id: str | None = None,
    alert_id: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
    before_id: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[CommandOut]:
    """Newest first."""
    query = select(Command).order_by(Command.id.desc()).limit(limit)
    if host_id is not None:
        query = query.where(Command.host_id == host_id)
    if alert_id is not None:
        query = query.where(Command.alert_id == alert_id)
    if before_id is not None:
        query = query.where(Command.id < before_id)
    return [CommandOut.model_validate(command) for command in session.scalars(query)]


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    recorded_at: datetime
    host_id: str
    kind: str
    path: str
    sha256: str | None
    size: int | None
    alert_id: int | None
    command_id: int | None
    note: str
    previous_hash: str
    entry_hash: str


@admin_router.get("/evidence")
def list_evidence(
    session: Database,
    host_id: str | None = None,
    before_id: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[EvidenceOut]:
    """Newest first."""
    query = select(Evidence).order_by(Evidence.id.desc()).limit(limit)
    if host_id is not None:
        query = query.where(Evidence.host_id == host_id)
    if before_id is not None:
        query = query.where(Evidence.id < before_id)
    return [EvidenceOut.model_validate(entry) for entry in session.scalars(query)]


@admin_router.get("/evidence/verify")
def verify_evidence(session: Database) -> dict[str, Any]:
    """Check that no entry was changed or removed. Note the head hash to check later."""
    return evidence.verify(session)
