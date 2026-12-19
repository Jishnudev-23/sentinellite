"""Tests for replaying stored events through the rules."""

import json
import sqlite3
import uuid
from contextlib import closing

import pytest
from test_rules import RULES, data_for

from tools.replay import main, refused_events, replay, summary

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


@pytest.fixture
def two_sources(tmp_path):
    """The server has the first event, the agent's log has that one and one the server refused."""
    path, log = tmp_path / "server.db", tmp_path / "agent.jsonl"
    lines, rows = [], []
    for minute, mechanism in ((1, "run_key"), (2, "logon_setting")):
        event = {
            "event_id": str(uuid.uuid4()),
            "host_id": "lab",
            "timestamp": f"2026-01-15T10:0{minute}:10+00:00",
            "event_type": "persistence",
            "agent_version": "0.2.0",
            "data": data_for("persistence", mechanism=mechanism),
        }
        lines.append(json.dumps(event))
        stamp = f"2026-01-15 10:0{minute}:10.000000"
        received = f"2026-01-15 10:0{minute}:12.000000"
        data = json.dumps(event["data"])
        rows.append((event["event_id"], stamp, received, "lab", "persistence", data))
    log.write_text("\n".join([*lines, '{"event_id": "half a li']), "utf-8")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY, event_id, timestamp, received_at,"
            " host_id, event_type, data)"
        )
        connection.execute(
            "INSERT INTO events (event_id, timestamp, received_at, host_id, event_type, data)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            rows[0],
        )
    return path, log


def test_events_the_server_refused_come_from_the_agent_log(two_sources):
    path, log = two_sources
    extra = refused_events(path, "lab", log)
    assert [data["mechanism"] for _, _, data in extra] == ["logon_setting"]
    assert refused_events(path, "other", log) == []
    alerts = replay(path, "lab", list(RULES.values()), extra)
    assert [a["rule_id"] for a in alerts] == ["SL-009", "SL-025"]


def test_report_says_that_it_is_a_replay(two_sources, tmp_path):
    path, log = two_sources
    attacks, normal, out = (tmp_path / name for name in ("attacks.json", "normal.json", "out.md"))
    attacks.write_text(json.dumps({**ATTACKS, "host": "LAB"}), "utf-8")
    normal.write_text(json.dumps({**NORMAL, "host": "LAB"}), "utf-8")
    arguments = ["--database", path, "--host", "lab", "--attacks", attacks, "--normal", normal]
    arguments += ["--agent-log", log, "--out", out]
    assert main([str(a) for a in arguments]) == 0
    text = out.read_text("utf-8")
    assert "from a replay" in text
    assert "1 of the events are from the agent's own log" in text
    assert "| Tests detected by an expected rule | 1 of 2 |" in text
    assert "2.0 s, 2.0 s (1 events)" in text
    assert "normal use | 0 |" in text
