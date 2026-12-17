"""Detects new or changed autostart entries by comparing snapshots."""

import logging
from collections.abc import Callable
from typing import Any

from agent.collectors.autostart import Entries, autostart_sources
from agent.util import clean_text

log = logging.getLogger(__name__)


class PersistenceCollector:
    """Reports autostart entries that are new, or now run something else.

    The first successful read of each source is its baseline and reports nothing.
    """

    event_type = "persistence"

    def __init__(self, sources: dict[str, Callable[[], Entries]] | None = None) -> None:
        self._sources = autostart_sources() if sources is None else sources
        self._known: dict[str, Entries] = {}

    def poll(self) -> list[dict[str, Any]]:
        events = []
        for mechanism, read in self._sources.items():
            try:
                current = read()
            except OSError as error:
                # Keep the old snapshot, or everything would look new next time.
                log.warning("%s: %s", mechanism, error)
                continue
            previous = self._known.get(mechanism)
            self._known[mechanism] = current
            if previous is None:
                continue
            for location, value in current.items():
                if location not in previous or previous[location] != value:
                    events.append(
                        {
                            "mechanism": mechanism,
                            "location": clean_text(location),
                            "value": clean_text(value),
                            "process_name": None,  # a snapshot does not show who did it
                        }
                    )
        return events
