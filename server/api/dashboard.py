"""Routes only the dashboard needs: login, live alerts, process trees and techniques."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from server.api.alerts import AlertOut
from server.api.deps import Database, is_admin_key, require_admin
from server.engine.attack import TACTICS, TECHNIQUES
from server.engine.tree import Start, build_tree
from server.models import Alert, StoredEvent
from server.ratelimit import limit
from server.sessions import COOKIE, LIFETIME_SECONDS

router = APIRouter()
protected = APIRouter(dependencies=[Depends(limit("admin")), Depends(require_admin)])

PING_SECONDS = 30
POLICY_VIOLATION = 1008
TRY_AGAIN_LATER = 1013

TREE_BEFORE = timedelta(hours=24)
TREE_AFTER = timedelta(hours=1)
MAX_TREE_EVENTS = 50_000


class Login(BaseModel):
    key: str = Field(max_length=1000)


SessionCookie = Annotated[str | None, Cookie(alias=COOKIE)]


@router.post("/login", status_code=204, dependencies=[Depends(limit("login"))])
def login(login: Login, request: Request, response: Response) -> None:
    """Swap the admin key for a cookie, because browsers cannot add headers to WebSockets."""
    if not is_admin_key(request, login.key):
        raise HTTPException(401, "wrong API key")
    response.set_cookie(
        COOKIE,
        request.app.state.sessions.create(),
        max_age=LIFETIME_SECONDS,
        httponly=True,  # scripts cannot read it
        samesite="strict",  # other websites cannot use it
        secure=request.url.scheme == "https",
    )


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, session: SessionCookie = None) -> None:
    request.app.state.sessions.remove(session)
    response.delete_cookie(COOKIE)


@router.websocket("/live")
async def live(socket: WebSocket) -> None:
    """Send each new alert as it happens."""
    token = socket.cookies.get(COOKIE)
    sessions = socket.app.state.sessions
    # Browsers let any page open a WebSocket, so check which page is asking.
    origin = urlsplit(socket.headers.get("origin", "")).netloc
    if origin != socket.headers.get("host") or not sessions.is_valid(token):
        await socket.close(POLICY_VIOLATION)
        return

    await socket.accept()
    broadcaster = socket.app.state.broadcaster
    subscriber = broadcaster.subscribe()
    # Nothing is expected from the browser. Reading only tells us when it leaves.
    reader = asyncio.ensure_future(_until_closed(socket))
    try:
        await socket.send_json({"type": "ready"})
        while not reader.done():
            getter = asyncio.ensure_future(subscriber.queue.get())
            await asyncio.wait(
                {getter, reader}, timeout=PING_SECONDS, return_when=asyncio.FIRST_COMPLETED
            )
            if not sessions.is_valid(token):
                getter.cancel()
                await socket.close(POLICY_VIOLATION)
                return
            if subscriber.lagging:  # it reconnects and loads what it missed
                getter.cancel()
                await socket.close(TRY_AGAIN_LATER)
                return
            if getter.done():
                await socket.send_json(getter.result())
            else:
                getter.cancel()
                if not reader.done():
                    await socket.send_json({"type": "ping"})
    except (WebSocketDisconnect, RuntimeError):
        pass  # the browser left while we were sending
    finally:
        reader.cancel()
        broadcaster.unsubscribe(subscriber)


async def _until_closed(socket: WebSocket) -> None:
    while (await socket.receive())["type"] != "websocket.disconnect":
        pass


@protected.get("/alerts/{alert_id}")
def get_alert(alert_id: int, session: Database) -> AlertOut:
    return AlertOut.model_validate(_find_alert(session, alert_id))


@protected.get("/alerts/{alert_id}/tree")
def get_tree(alert_id: int, session: Database) -> dict[str, Any]:
    """The process tree around an alert, or null if its process is unknown."""
    event = _find_alert(session, alert_id).event
    query = (
        select(StoredEvent)
        .where(
            StoredEvent.host_id == event.host_id,
            StoredEvent.event_type == "process",
            StoredEvent.timestamp >= event.timestamp - TREE_BEFORE,
            StoredEvent.timestamp <= event.timestamp + TREE_AFTER,
        )
        .order_by(StoredEvent.timestamp.desc(), StoredEvent.id.desc())
        .limit(MAX_TREE_EVENTS)
    )
    rows = reversed(session.scalars(query).all())
    starts = [Start(row.id, row.timestamp, row.data) for row in rows]
    return {"tree": build_tree(starts, event.id, event.event_type, event.timestamp, event.data)}


def _find_alert(session: Database, alert_id: int) -> Alert:
    alert = session.get(Alert, alert_id) if 0 < alert_id < 2**63 else None
    if alert is None:
        raise HTTPException(404, "unknown alert")
    return alert


@protected.get("/techniques")
def list_techniques(request: Request, session: Database) -> dict[str, Any]:
    """Every ATT&CK technique the rules cover, with its number of alerts."""
    counts = dict(
        session.execute(select(Alert.rule_id, func.count()).group_by(Alert.rule_id)).all()
    )
    found: dict[str, dict[str, Any]] = {}
    for rule in request.app.state.detector.rules:
        for technique in rule.techniques:
            name, tactic = TECHNIQUES.get(technique, (technique, "Other"))
            entry = found.setdefault(
                technique,
                {"id": technique, "name": name, "tactic": tactic, "alerts": 0, "rules": []},
            )
            entry["alerts"] += counts.get(rule.id, 0)
            entry["rules"].append(rule.id)
    return {
        "tactics": [*TACTICS, "Other"],
        "techniques": [found[technique] for technique in sorted(found)],
    }


@protected.get("/alerts-by-severity")
def count_alerts(
    session: Database,
    host_id: str | None = None,
    hours: Annotated[int | None, Query(ge=1, le=8760)] = None,
) -> dict[str, int]:
    """Numbers of alerts, optionally only those of the last hours."""
    query = select(Alert.severity, func.count()).group_by(Alert.severity)
    if host_id is not None:
        query = query.where(Alert.host_id == host_id)
    if hours is not None:
        query = query.where(Alert.created_at >= datetime.now(UTC) - timedelta(hours=hours))
    return dict(session.execute(query).all())
