"""The evidence log: an append-only record of flagged files with their hashes.

Each entry stores the hash of the entry before it, so that changing or removing one breaks
the chain from there on. The database also refuses edits and deletes (see db.py). Someone
with full access to the database file can still rebuild the whole chain, so note the head
hash from /evidence/verify somewhere safe if it matters.
"""

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from server.models import Alert, Evidence

GENESIS = "0" * 64
_lock = threading.Lock()  # appending must not interleave, or the chain would fork


@dataclass(frozen=True)
class Entry:
    host_id: str
    kind: str
    path: str
    sha256: str | None
    size: int | None
    alert_id: int | None
    command_id: int | None
    note: str


def entry_hash(row: Evidence) -> str:
    fields: dict[str, Any] = {
        "recorded_at": row.recorded_at.astimezone(UTC).isoformat(),
        "host_id": row.host_id,
        "kind": row.kind,
        "path": row.path,
        "sha256": row.sha256,
        "size": row.size,
        "alert_id": row.alert_id,
        "command_id": row.command_id,
        "note": row.note,
        "previous_hash": row.previous_hash,
    }
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def record(engine: Engine, entries: list[Entry]) -> None:
    """Append entries in their own transaction."""
    if not entries:
        return
    with _lock, Session(engine) as session:
        last = session.scalars(select(Evidence).order_by(Evidence.id.desc()).limit(1)).first()
        previous = last.entry_hash if last else GENESIS
        # Microseconds are dropped, so that the time reads back exactly as it was hashed.
        now = datetime.now(UTC).replace(microsecond=0)
        for entry in entries:
            row = Evidence(recorded_at=now, previous_hash=previous, **entry.__dict__)
            row.entry_hash = previous = entry_hash(row)
            session.add(row)
        session.commit()


def flagged(alert: Alert) -> Entry | None:
    """The file a rule alert is about, if it names one.

    Anomaly alerts are about a whole minute, not about the last file of it, so they add none.
    """
    if alert.details is not None:
        return None
    event = alert.event
    data = event.data
    if event.event_type == "file" and data["action"] != "delete":
        path, size = data["path"], data["size"]
    elif event.event_type == "process" and data["exe_path"]:
        path, size = data["exe_path"], None
    else:
        return None
    note = f"{alert.rule_id}: {alert.title}"
    return Entry(alert.host_id, "flagged", path, data["sha256"], size, alert.id, None, note)


def verify(session: Session) -> dict[str, Any]:
    """Recompute the chain. Reports the first entry that does not fit, if any."""
    previous = GENESIS
    count = 0
    for row in session.scalars(select(Evidence).order_by(Evidence.id)).yield_per(1000):
        count += 1
        if row.previous_hash != previous or entry_hash(row) != row.entry_hash:
            return {"valid": False, "entries": count, "first_bad_id": row.id, "head": None}
        previous = row.entry_hash
    return {"valid": True, "entries": count, "first_bad_id": None, "head": previous}
