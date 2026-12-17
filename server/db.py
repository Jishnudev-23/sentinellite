"""Database connection."""

from typing import Any

from sqlalchemy import Engine, create_engine, event, make_url

from server.models import Base


def open_database(url: str) -> Engine:
    """Connect and create any missing tables."""
    if make_url(url).database in (None, "", ":memory:"):
        # All requests would share one connection and disturb each other's transactions.
        raise ValueError("an in-memory database is not supported, use a file")
    engine = create_engine(url)

    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def configure(connection: Any, _: Any) -> None:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")  # read while an agent writes

    Base.metadata.create_all(engine)
    return engine
