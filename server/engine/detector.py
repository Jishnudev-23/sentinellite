"""Checks each stored event against every rule."""

import threading
from datetime import datetime, timedelta
from typing import Any

from server.engine.rules import Rule, Threshold


class _Window:
    """Counts different values seen for one rule on one host."""

    def __init__(self, threshold: Threshold) -> None:
        self._threshold = threshold
        self._length = timedelta(seconds=threshold.seconds)
        self._seen: dict[Any, datetime] = {}
        self._quiet_until: datetime | None = None

    def add(self, value: Any, when: datetime) -> bool:
        """Record a value. True if this one reaches the threshold."""
        if self._quiet_until and when < self._quiet_until:
            return False  # one burst should give one alert, not one per file
        self._seen[value] = when
        start = when - self._length
        self._seen = {v: t for v, t in self._seen.items() if t > start}
        if len(self._seen) < self._threshold.count:
            return False
        self._seen.clear()
        self._quiet_until = when + self._length
        return True


class Detector:
    """Thread-safe. Counts for threshold rules are kept in memory only."""

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self._windows: dict[tuple[str, str], _Window] = {}
        self._lock = threading.Lock()

    def check(
        self, host_id: str, event_type: str, when: datetime, data: dict[str, Any]
    ) -> list[Rule]:
        """Return the rules that raise an alert for this event."""
        return [
            rule
            for rule in self.rules
            if rule.matches(event_type, data) and self._is_due(rule, host_id, when, data)
        ]

    def _is_due(self, rule: Rule, host_id: str, when: datetime, data: dict[str, Any]) -> bool:
        if rule.threshold is None:
            return True
        with self._lock:
            window = self._windows.setdefault((rule.id, host_id), _Window(rule.threshold))
            return window.add(data[rule.threshold.field], when)
