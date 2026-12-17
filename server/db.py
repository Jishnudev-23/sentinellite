"""Database connection."""

from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.pool import StaticPool

from server.models import Base


def open_database(url: str) -> Engine:
    """Connect and create any missing tables."""
    options: dict[str, Any] = {}
    if url == "sqlite://":  # in memory, for tests: every thread must share one connection
        options = {"poolclass": StaticPool, "connect_args": {"check_same_thread": False}}
    engine = create_engine(url, **options)

    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def configure(connection: Any, _: Any) -> None:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")  # read while an agent writes

    Base.metadata.create_all(engine)
    return engine
