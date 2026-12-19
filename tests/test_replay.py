"""Tests for replaying stored events through the rules."""

import json
import sqlite3
from contextlib import closing

import pytest
from test_rules import RULES, data_for

from tools.replay import replay, summary

ATTACKS = {
    "start": "2026-01-15T10:00:00Z",
    "end": "2026-01-15T10:10:00Z",
    "tests": [
        {
            "technique": technique,
            "number": number,
            "name": "Test",
            "start": f"2026-01-15T10:0{number}:00Z",
            "end": f"2026-01-15T10:0{number}:30Z",
            "ran": ran,
        }
        for number, technique, ran in [
            (1, "T1547.001", True),
            (2, "T1490", True),
            (3, "T1490", False),
        ]
    ],
}
NORMAL = {"start": "2026-01-15T08:00:00Z", "end": "2026-01-15T09:00:00Z"}


@pytest.fixture
def database(tmp_path):
    run_key = json.dumps(data_for("persistence", mechanism="run_key"))
    rows = [
        ("2026-01-15 08:30:00.000000", "lab", "persistence", run_key),  # normal use
        ("2026-01-15 10:01:10.000000", "lab", "persistence", run_key),  # test 1
        ("2026-01-15 10:01:40.000000", "lab", "persistence", run_key),  # cleanup after it
        ("2026-01-15 10:02:10.000000", "other", "persistence", run_key),
    ]
    path = tmp_path / "events.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp, host_id, event_type, data)"
        )
        connection.executemany(
            "INSERT INTO events (timestamp, host_id, event_type, data) VALUES (?, ?, ?, ?)", rows
        )
    return path


def test_replay_reads_one_host(database):
    alerts = replay(database, "lab", list(RULES.values()))
    assert [a["rule_id"] for a in alerts] == ["SL-009"] * 3


def test_summary_separates_tests_cleanup_and_normal_use(database):
    rules = list(RULES.values())
    text = summary(rules, replay(database, "lab", rules), ATTACKS, NORMAL)
    assert "Techniques detected: 1 of 2" in text
    assert "Tests detected: 1 of 2" in text
    assert "Not detected: T1490-2" in text
    assert "outside its tests: SL-009 x1" in text
    assert "normal use: SL-009 x1" in text
