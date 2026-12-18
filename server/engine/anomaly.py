"""Flags minutes with unusual activity, using an Isolation Forest per host.

The Isolation Forest (Liu, Ting and Zhou, 2008) builds random trees that split the data at
random values. Unusual points are separated from the rest after few splits, so a short
average path means an outlier. scikit-learn has one, but Windows Smart App Control blocks its
compiled files, so this is a small pure-Python version of the same algorithm.

Each minute of a host becomes three numbers: processes started, files written and new network
connections. A model is trained on a baseline period that is assumed to be normal.

The forest only splits within the range it was trained on, so a count far beyond anything in
the baseline scores no higher than the busiest normal minute. Such counts are flagged by a
plain comparison instead: FAR_ABOVE times the usual busy level, and at least FAR_MARGIN more.
"""

import math
import random
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

FEATURES = ("process_starts", "file_writes", "new_connections")
TREES = 100
SAMPLE_SIZE = 256
MIN_MINUTES = 60
# Scores run from 0 to 1. Around 0.5 is ordinary; clear outliers score well above.
MIN_THRESHOLD = 0.6
KEEP_MINUTES = 10
FAR_ABOVE = 3
FAR_MARGIN = 10

Row = list[float]
Node = list[Any]  # a leaf is [size]; a split is [feature, value, left, right]


def feature_index(event_type: str, data: dict[str, Any]) -> int | None:
    """Which count an event adds to, if any."""
    if event_type == "process":
        return 0
    if event_type == "file" and data.get("action") in ("create", "modify"):
        return 1
    if event_type == "network":
        return 2
    return None


def _transform(counts: Iterable[float]) -> Row:
    # Counts grow fast in a burst. The logarithm keeps one busy minute from flattening the rest.
    return [math.log1p(count) for count in counts]


def _average_path(size: int) -> float:
    """Average path length of an unsuccessful search in a binary search tree of this size."""
    if size <= 1:
        return 0.0
    if size == 2:
        return 1.0
    return 2 * (math.log(size - 1) + 0.5772156649) - 2 * (size - 1) / size


class IsolationForest:
    def __init__(self, trees: list[Node], sample_size: int) -> None:
        self.trees = trees
        self.sample_size = sample_size

    @classmethod
    def fit(cls, rows: list[Row], seed: int = 0) -> "IsolationForest":
        rng = random.Random(seed)  # noqa: S311 - randomness for sampling, not for secrets
        size = min(SAMPLE_SIZE, len(rows))
        limit = math.ceil(math.log2(max(size, 2)))
        trees = [_grow(rng.sample(rows, size), 0, limit, rng) for _ in range(TREES)]
        return cls(trees, size)

    def score(self, row: Row) -> float:
        length = sum(_path(tree, row, 0) for tree in self.trees) / len(self.trees)
        return 2 ** (-length / _average_path(self.sample_size))

    def to_dict(self) -> dict[str, Any]:
        return {"trees": self.trees, "sample_size": self.sample_size}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IsolationForest":
        return cls(data["trees"], data["sample_size"])


def _grow(rows: list[Row], depth: int, limit: int, rng: random.Random) -> Node:
    if depth >= limit or len(rows) <= 1:
        return [len(rows)]
    ranges = [(i, min(r[i] for r in rows), max(r[i] for r in rows)) for i in range(len(rows[0]))]
    usable = [(i, low, high) for i, low, high in ranges if low < high]
    if not usable:  # all the same: nothing left to split
        return [len(rows)]
    feature, low, high = rng.choice(usable)
    value = rng.uniform(low, high)
    left = [row for row in rows if row[feature] < value]
    right = [row for row in rows if row[feature] >= value]
    return [feature, value, _grow(left, depth + 1, limit, rng), _grow(right, depth + 1, limit, rng)]


def _path(node: Node, row: Row, depth: int) -> float:
    while len(node) == 4:
        node = node[2] if row[node[0]] < node[1] else node[3]
        depth += 1
    return depth + _average_path(node[0])


def _percentile(values: list[float], share: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(share * len(ordered)))]


def train(minutes: list[list[int]], seed: int = 0) -> dict[str, Any]:
    """Train on per-minute counts. Raises ValueError if there are too few minutes."""
    if len(minutes) < MIN_MINUTES:
        raise ValueError(
            f"need at least {MIN_MINUTES} minutes of recorded activity, found {len(minutes)}"
        )
    rows = [_transform(counts) for counts in minutes]
    forest = IsolationForest.fit(rows, seed)
    scores = [forest.score(row) for row in rows]
    return {
        "forest": forest.to_dict(),
        # Rarer than nearly every baseline minute, and never below a clear outlier score.
        "threshold": round(max(MIN_THRESHOLD, _percentile(scores, 0.995)), 4),
        # What a busy normal minute looks like, to explain alerts and to ignore quiet minutes.
        "usual": [_percentile([m[i] for m in minutes], 0.99) for i in range(len(FEATURES))],
    }


def minute_counts(events: Iterable[tuple[datetime, str, dict[str, Any]]]) -> list[list[int]]:
    """Counts for every minute from the first event to the last, including quiet ones."""
    buckets: dict[int, list[int]] = {}
    for timestamp, event_type, data in events:
        minute = int(timestamp.timestamp() // 60)
        counts = buckets.setdefault(minute, [0] * len(FEATURES))
        index = feature_index(event_type, data)
        if index is not None:
            counts[index] += 1
    if not buckets:
        return []
    first, last = min(buckets), max(buckets)
    return [buckets.get(minute, [0] * len(FEATURES)) for minute in range(first, last + 1)]


class _Model:
    def __init__(self, data: dict[str, Any]) -> None:
        self.forest = IsolationForest.from_dict(data["forest"])
        self.threshold = data["threshold"]
        self.usual = data["usual"]


class _Minute:
    def __init__(self) -> None:
        self.counts = [0] * len(FEATURES)
        self.last_row = 0
        self.flagged = False


class AnomalyMonitor:
    """Keeps the current minutes of each host with a model, and scores them as they fill."""

    def __init__(self) -> None:
        self._models: dict[str, _Model] = {}
        self._minutes: dict[str, dict[int, _Minute]] = {}
        self._lock = threading.Lock()

    def set_model(self, host_id: str, data: dict[str, Any] | None) -> None:
        with self._lock:
            self._minutes.pop(host_id, None)
            if data is None:
                self._models.pop(host_id, None)
            else:
                self._models[host_id] = _Model(data)

    def observe(
        self, host_id: str, events: list[tuple[int, datetime, str, dict[str, Any]]]
    ) -> list[tuple[int, dict[str, Any]]]:
        """Add (row id, time, type, data) events. Returns (row id, details) per unusual minute.

        A minute is flagged at most once, as soon as it is unusual, without waiting for it
        to end. Unusually quiet minutes are ignored.
        """
        with self._lock:
            model = self._models.get(host_id)
            if model is None:
                return []
            minutes = self._minutes.setdefault(host_id, {})
            touched = set()
            for row_id, timestamp, event_type, data in events:
                key = int(timestamp.timestamp() // 60)
                minute = minutes.setdefault(key, _Minute())
                minute.last_row = max(minute.last_row, row_id)
                index = feature_index(event_type, data)
                if index is not None:
                    minute.counts[index] += 1
                    touched.add(key)
            found = []
            for key in sorted(touched):
                minute = minutes[key]
                pairs = list(zip(minute.counts, model.usual, strict=True))
                if minute.flagged or not any(count > usual for count, usual in pairs):
                    continue
                score = model.forest.score(_transform(minute.counts))
                far = any(
                    count >= max(usual * FAR_ABOVE, usual + FAR_MARGIN) for count, usual in pairs
                )
                if far or score >= model.threshold:
                    minute.flagged = True
                    reason = "far above the baseline" if far else "unusual combination"
                    details = _details(key, minute, model, score, reason)
                    found.append((minute.last_row, details))
            for key in sorted(minutes)[:-KEEP_MINUTES]:
                del minutes[key]
            return found


def _details(key: int, minute: _Minute, model: _Model, score: float, reason: str) -> dict[str, Any]:
    return {
        "minute": datetime.fromtimestamp(key * 60, UTC).isoformat(),
        "reason": reason,
        "score": round(score, 3),
        "threshold": model.threshold,
        "counts": dict(zip(FEATURES, minute.counts, strict=True)),
        "usual": dict(zip(FEATURES, model.usual, strict=True)),
    }
