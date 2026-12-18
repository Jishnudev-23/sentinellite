"""Database tables."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class UtcDateTime(TypeDecorator):
    """SQLite forgets time zones, so store UTC and put the zone back when reading."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        return None if value is None else value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        return None if value is None else value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    pass


# Columns added after the first release must allow null, so that db.py can add them to an
# existing database.


class Host(Base):
    __tablename__ = "hosts"

    host_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    # Checking an HMAC needs the key itself, so it cannot be stored as a hash.
    # None means the key was revoked and the host may enroll again.
    key: Mapped[str | None] = mapped_column(String(64))
    agent_version: Mapped[str] = mapped_column(String(32))
    enrolled_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime)
    # Handed out by key rotation. It replaces `key` the first time the agent signs with it.
    next_key: Mapped[str | None] = mapped_column(String(64))
    # As last reported by the agent.
    agent_hash: Mapped[str | None] = mapped_column(String(64))
    response_mode: Mapped[str | None] = mapped_column(String(16))
    isolated: Mapped[bool | None]
    status_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class StoredEvent(Base):
    __tablename__ = "events"
    # Unique per host, so that one host cannot block another's events by reusing their ids.
    __table_args__ = (UniqueConstraint("host_id", "event_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(36))
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.host_id"))
    timestamp: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    received_at: Mapped[datetime] = mapped_column(UtcDateTime)
    event_type: Mapped[str] = mapped_column(String(16), index=True)
    agent_version: Mapped[str] = mapped_column(String(32))
    data: Mapped[dict[str, Any]] = mapped_column(JSON)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.host_id"), index=True)
    event_row: Mapped[int] = mapped_column(ForeignKey("events.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(16), index=True)
    # Copied from the rule, so that editing it later does not rewrite old alerts.
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16))
    techniques: Mapped[list[str]] = mapped_column(JSON)
    # Why the anomaly model raised it. None for rule alerts.
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON)

    event: Mapped[StoredEvent] = relationship()


class Command(Base):
    """A response action for one host, from request to result."""

    __tablename__ = "commands"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.host_id"), index=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id"), index=True)
    action: Mapped[str] = mapped_column(String(32))
    arguments: Mapped[dict[str, Any]] = mapped_column(JSON)
    # pending, sent, then the agent's answer: dry_run, done, refused or failed
    status: Mapped[str] = mapped_column(String(16), index=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime)


class Evidence(Base):
    """Append-only record of flagged files. Each entry includes the hash of the one before."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    recorded_at: Mapped[datetime] = mapped_column(UtcDateTime)
    host_id: Mapped[str] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # flagged, quarantined or restored
    path: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str | None] = mapped_column(String(64))
    size: Mapped[int | None]
    alert_id: Mapped[int | None]
    command_id: Mapped[int | None]
    note: Mapped[str] = mapped_column(Text)
    previous_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class Baseline(Base):
    """A host's trained anomaly model."""

    __tablename__ = "baselines"

    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.host_id"), primary_key=True)
    trained_at: Mapped[datetime] = mapped_column(UtcDateTime)
    start: Mapped[datetime] = mapped_column(UtcDateTime)
    end: Mapped[datetime] = mapped_column(UtcDateTime)
    minutes: Mapped[int]
    threshold: Mapped[float] = mapped_column(Float)
    model: Mapped[dict[str, Any]] = mapped_column(JSON)
