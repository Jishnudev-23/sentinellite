"""Database connection."""

from typing import Any

from sqlalchemy import Engine, create_engine, event, inspect, make_url, text

from server.models import Base

# The evidence log may only grow. Ordinary deletes and edits are refused by the database itself.
_APPEND_ONLY = (
    "CREATE TRIGGER IF NOT EXISTS evidence_no_{0} BEFORE {0} ON evidence "
    "BEGIN SELECT RAISE(ABORT, 'the evidence log is append-only'); END"
)


def open_database(url: str) -> Engine:
    """Connect, create any missing tables and columns, and protect the evidence log."""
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
    _add_missing_columns(engine)
    if engine.dialect.name == "sqlite":
        with engine.begin() as connection:
            for operation in ("UPDATE", "DELETE"):
                connection.execute(text(_APPEND_ONLY.format(operation)))
    return engine


def _add_missing_columns(engine: Engine) -> None:
    """Bring a database made by an earlier version up to date, keeping its data."""
    inspector = inspect(engine)
    with engine.begin() as connection:
        for table in Base.metadata.sorted_tables:
            existing = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in existing:
                    continue
                if not column.nullable:
                    raise RuntimeError(f"cannot add required column {table.name}.{column.name}")
                kind = column.type.compile(engine.dialect)
                # Names come from our own models, never from input.
                statement = f"ALTER TABLE {table.name} ADD COLUMN {column.name} {kind}"
                connection.execute(text(statement))
