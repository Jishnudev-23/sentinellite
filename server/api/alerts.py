"""Routes used by people and the dashboard: /alerts and /rules."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from server.api.admin import EventOut
from server.api.deps import Database, require_admin
from server.engine.rules import Rule, Severity
from server.models import Alert
from server.ratelimit import limit

router = APIRouter(dependencies=[Depends(limit("admin")), Depends(require_admin)])


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    host_id: str
    rule_id: str
    title: str
    severity: str
    techniques: list[str]
    details: dict[str, Any] | None = None
    event: EventOut


@router.get("/alerts")
def list_alerts(
    session: Database,
    host_id: str | None = None,
    severity: Severity | None = None,
    rule_id: str | None = None,
    before_id: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AlertOut]:
    """Newest first. For the next page, pass the last id as before_id."""
    query = select(Alert).options(joinedload(Alert.event)).order_by(Alert.id.desc()).limit(limit)
    if host_id is not None:
        query = query.where(Alert.host_id == host_id)
    if severity is not None:
        query = query.where(Alert.severity == severity)
    if rule_id is not None:
        query = query.where(Alert.rule_id == rule_id)
    if before_id is not None:
        query = query.where(Alert.id < before_id)
    return [AlertOut.model_validate(alert) for alert in session.scalars(query)]


@router.get("/rules")
def list_rules(request: Request) -> list[Rule]:
    return request.app.state.detector.rules
