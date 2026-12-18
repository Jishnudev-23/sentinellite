"""Tests for the anomaly model and its use by the server."""

import json
import random
from datetime import UTC, datetime, timedelta

import pytest
from conftest import make_event
from test_server import enroll, post

from server.engine import anomaly
from server.engine.anomaly import AnomalyMonitor, IsolationForest, minute_counts, train


def poisson(rng, mean):
    """Counts like real ones: usually near the mean, sometimes a little more."""
    limit, count, product = pow(2.718281828, -mean), 0, 1.0
    while True:
        product *= rng.random()
        if product < limit:
            return count
        count += 1


def baseline(minutes=600, seed=1):
    rng = random.Random(seed)
    return [[poisson(rng, 3), poisson(rng, 5), poisson(rng, 2)] for _ in range(minutes)]


@pytest.fixture(scope="module")
def model():
    return train(baseline())


def score(model, counts):
    forest = IsolationForest.from_dict(model["forest"])
    return forest.score(anomaly._transform(counts))


def test_ordinary_minutes_score_low_and_odd_combinations_high(model):
    assert score(model, [3, 5, 2]) < 0.5
    assert score(model, [12, 15, 8]) >= model["threshold"]


def test_training_is_repeatable_and_survives_storage(model):
    again = train(baseline())
    assert again["threshold"] == model["threshold"]
    restored = IsolationForest.from_dict(json.loads(json.dumps(model["forest"])))
    assert restored.score([1.0, 1.5, 1.0]) == IsolationForest.from_dict(model["forest"]).score(
        [1.0, 1.5, 1.0]
    )


def test_threshold_is_never_below_a_clear_outlier_score(model):
    assert model["threshold"] >= anomaly.MIN_THRESHOLD
    assert model["usual"][1] >= 5


def test_too_little_baseline_is_refused():
    with pytest.raises(ValueError, match="at least 60 minutes"):
        train(baseline(59))


def test_identical_minutes_do_not_break_training():
    model = train([[1, 1, 1]] * 100)
    assert 0 < score(model, [1, 1, 1]) <= 1


def test_minutes_are_counted_including_quiet_ones():
    start = datetime(2026, 1, 1, 12, 0, 30, tzinfo=UTC)
    events = [
        (start, "process", {}),
        (start, "file", {"action": "create"}),
        (start, "file", {"action": "delete"}),  # not a write
        (start + timedelta(minutes=2), "network", {}),
        (start + timedelta(minutes=2), "persistence", {}),
    ]
    assert minute_counts(events) == [[1, 1, 0], [0, 0, 0], [0, 0, 1]]
    assert minute_counts([]) == []


def feed(monitor, start, counts, first_row=1):
    kinds = [("process", {}), ("file", {"action": "modify"}), ("network", {})]
    events = []
    for (event_type, data), count in zip(kinds, counts, strict=True):
        events += [(first_row + len(events) + i, start, event_type, data) for i in range(count)]
    return monitor.observe("lab", events)


def test_monitor_flags_a_burst_once_and_ignores_normal_minutes(model):
    monitor = AnomalyMonitor()
    minute = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    assert feed(monitor, minute, [100, 100, 100]) == []  # no model yet
    monitor.set_model("lab", model)
    assert feed(monitor, minute, [3, 5, 2]) == []
    found = feed(monitor, minute, [0, 400, 0], first_row=100)
    assert len(found) == 1
    row, details = found[0]
    assert row == 499
    assert details["counts"]["file_writes"] == 405
    assert details["reason"] == "far above the baseline"
    assert feed(monitor, minute, [0, 100, 0]) == []  # same minute: already flagged
    later = minute + timedelta(minutes=1)
    assert len(feed(monitor, later, [0, 400, 0])) == 1


def test_quiet_minutes_are_never_flagged(model):
    monitor = AnomalyMonitor()
    monitor.set_model("lab", model)
    minute = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    assert feed(monitor, minute, [0, 0, 1]) == []


def test_monitor_keeps_only_recent_minutes(model):
    monitor = AnomalyMonitor()
    monitor.set_model("lab", model)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    for number in range(30):
        feed(monitor, start + timedelta(minutes=number), [1, 1, 1])
    assert len(monitor._minutes["lab"]) == anomaly.KEEP_MINUTES


# Through the server


def old_events(minutes):
    """File events of past minutes, so that a baseline can be trained."""
    rng = random.Random(2)
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    events = []
    for number in range(minutes):
        when = now - timedelta(minutes=minutes - number)
        for _ in range(poisson(rng, 2)):
            events.append(
                make_event(path=f"C:\\old\\{number}.docx").model_copy(update={"timestamp": when})
            )
    return events


def test_baseline_is_trained_and_bursts_raise_an_alert(client, admin):
    key = enroll(client).json()["host_key"]
    events = old_events(120)
    for start in range(0, len(events), 400):
        post(client, key, events[start : start + 400])
    trained = admin.post("/hosts/lab/baseline?hours=3")
    assert trained.status_code == 201, trained.text
    assert trained.json()["minutes"] >= 100
    assert admin.get("/hosts").json()[0]["baseline_minutes"] == trained.json()["minutes"]

    burst = [make_event(path=f"C:\\data\\{n}.docx") for n in range(200)]
    post(client, key, burst)
    alerts = [a for a in admin.get("/alerts").json() if a["rule_id"] == "ANOMALY"]
    assert len(alerts) == 1
    assert alerts[0]["details"]["counts"]["file_writes"] == 200
    assert alerts[0]["severity"] == "medium"
    assert admin.get("/evidence").json() == []  # a busy minute flags no single file

    assert admin.delete("/hosts/lab/baseline").status_code == 204
    post(client, key, [make_event(path=f"C:\\data\\x{n}.docx") for n in range(200)])
    assert len([a for a in admin.get("/alerts").json() if a["rule_id"] == "ANOMALY"]) == 1


def test_baseline_needs_enough_history(client, admin):
    key = enroll(client).json()["host_key"]
    post(client, key, [make_event()])
    response = admin.post("/hosts/lab/baseline")
    assert response.status_code == 422
    assert "at least 60 minutes" in response.json()["detail"]
    assert admin.post("/hosts/nobody/baseline").status_code == 404
    assert admin.delete("/hosts/lab/baseline").status_code == 404


def test_trained_models_are_loaded_again_after_a_restart(app, client, admin, tmp_path):
    from server.main import create_app

    key = enroll(client).json()["host_key"]
    post(client, key, old_events(120))
    admin.post("/hosts/lab/baseline?hours=3")
    restarted = create_app(app.state.settings)
    assert "lab" in restarted.state.anomaly._models
    restarted.state.engine.dispose()
