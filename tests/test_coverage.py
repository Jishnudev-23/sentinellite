"""Tests for the coverage report generator."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_rules import data_for
from test_server import enroll, post

from common.schema import new_event
from tools import coverage
from tools.coverage import Outcome, evaluate, latency, matches

NOW = datetime.now(UTC).replace(microsecond=0)


def at(seconds):
    return (NOW + timedelta(seconds=seconds)).isoformat()


def hidden_powershell(when):
    data = data_for(
        "process",
        name="powershell.exe",
        exe_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        cmdline="powershell.exe -WindowStyle Hidden -Command Start-Sleep 1",
    )
    event = new_event("process", "lab", "0.8.0", data)
    return event.model_copy(update={"timestamp": NOW + timedelta(seconds=when)})


def run(tests, start=-600, end=600):
    return {"mode": "attacks", "host": "lab", "start": at(start), "end": at(end), "tests": tests}


def lab_test(technique, number, start, end, ran=True):
    return {
        "technique": technique,
        "number": number,
        "name": f"test {number}",
        "start": at(start),
        "end": at(end),
        "ran": ran,
    }


def test_parent_and_child_techniques_match():
    assert matches("T1059", "T1059.001")
    assert matches("T1059.001", "T1059")
    assert matches("T1059.001", "T1059.001")
    assert not matches("T1059.001", "T1059.002")
    assert not matches("T105", "T1059")


def test_alerts_count_only_inside_their_test_window():
    rules = [{"id": "SL-006", "techniques": ["T1564.003", "T1059.001"]}]
    alerts = [{"rule_id": "SL-006", "event": {"timestamp": at(5)}}]
    tests = [
        lab_test("T1564.003", 1, 0, 30),
        lab_test("T1564.003", 2, 100, 130),
        lab_test("T1490", 1, 200, 230),
        {"technique": "T1036.008", "number": None, "name": "No test", "ran": False},
    ]
    first, second, other, missing = evaluate(tests, rules, alerts)
    assert (first.detected, first.raised) == (True, ["SL-006"])
    assert (second.detected, second.raised) == (False, [])
    assert other.expected == [] and other.detected is False
    assert missing.detected is None


def test_alerts_from_the_cleanup_do_not_count():
    rules = [{"id": "SL-006", "techniques": ["T1564.003"]}]
    alerts = [{"rule_id": "SL-006", "event": {"timestamp": at(35)}}]
    [result] = evaluate([lab_test("T1564.003", 1, 0, 30)], rules, alerts)
    assert result.detected is False


def test_latency_is_summarised():
    events = [{"timestamp": at(0), "received_at": at(seconds)} for seconds in (1, 2, 3, 4, 20)]
    assert latency(events) == {"median": 3.0, "p95": 20.0, "events": 5}
    assert latency([]) is None


def test_report_without_results_lists_what_is_to_be_tested(admin):
    report = coverage.build(lambda path: admin.get(path).json(), None, None, None)
    assert "No lab results yet" in report
    assert "| T1490 | To be run | SL-020 |" in report
    assert "Not measured yet" in report
    assert "| SL-020 | Backups or recovery disabled | T1490 |" in report


def test_report_from_a_lab_run(client, admin):
    key = enroll(client).json()["host_key"]
    post(
        client, key, [hidden_powershell(10), hidden_powershell(700)]
    )  # during a test, during normal use
    attacks = run([lab_test("T1564.003", 1, 0, 30), lab_test("T1490", 1, 60, 90)])
    attacks["agent"] = {"cpu_percent": 1.5, "peak_memory_mb": 60.2, "samples": 3, "cores": 4}
    normal = {"mode": "normal", "host": "lab", "start": at(650), "end": at(650 + 3600)}
    report = coverage.build(lambda path: admin.get(path).json(), None, attacks, normal)
    assert "| Techniques detected by at least one test | 1 of 2 |" in report
    assert "| Tests detected by an expected rule | 1 of 2 |" in report
    assert "| T1564.003 | 1. test 1 | SL-006, SL-024 | SL-006 | Yes |" in report
    assert "| T1490 | 1. test 1 | SL-020 | None | No |" in report
    assert "| False positives in 1.0 hours of normal use | 1 |" in report
    assert "| SL-006 | PowerShell with a hidden window | 1 |" in report
    assert "1.5% of 4 cores, 60.2 MB" in report
    assert "Event latency" in report


def test_pages_until_older_than_the_start(monkeypatch):
    monkeypatch.setattr(coverage, "PAGE", 2)
    items = [{"id": 10 - n, "timestamp": at(-n)} for n in range(1, 8)]  # newest has the highest id
    asked = []

    def fetch(path):
        asked.append(path)
        before = int(path.split("before_id=")[1]) if "before_id" in path else 100
        return [item for item in items if item["id"] < before][:2]

    found = coverage.newest_first(fetch, "/events", {}, NOW - timedelta(seconds=4.5))
    assert [item["id"] for item in found] == [9, 8, 7, 6]
    assert len(asked) == 3


def test_command_line_writes_the_report(app, admin, tmp_path, monkeypatch):
    monkeypatch.setattr(
        coverage, "server_fetch", lambda server, key: lambda path: admin.get(path).json()
    )
    results = tmp_path / "attacks.json"
    results.write_text(json.dumps(run([lab_test("T1490", 1, 0, 30)])), encoding="utf-8-sig")
    out = tmp_path / "coverage.md"
    monkeypatch.setenv("SENTINEL_ADMIN_KEY", "x")
    assert coverage.main(["--attacks", str(results), "--out", str(out)]) == 0
    assert "| T1490 | 1. test 1 | SL-020 | None | No |" in out.read_text("utf-8")
    monkeypatch.delenv("SENTINEL_ADMIN_KEY")
    assert coverage.main(["--out", str(out)]) == 2
    monkeypatch.setenv("SENTINEL_ADMIN_KEY", "x")
    assert coverage.main(["--server", "file:///etc/passwd", "--out", str(out)]) == 2


@pytest.mark.parametrize("note", ["a | b", "two\nlines"])
def test_notes_cannot_break_the_table(note):
    rendered = coverage.render([], [Outcome("T1", 1, "x", [], note=note)], None, None, None, {}, {})
    row = next(line for line in rendered.splitlines() if line.startswith("| T1 |"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 7  # still seven columns


def test_blocked_tests_do_not_count_and_errors_are_noted(tmp_path: Path) -> None:
    def ran(number: int, note: str = "") -> dict:
        return {
            "technique": "T1105",
            "number": number,
            "name": "Test",
            "start": "2026-12-19T02:00:00.5Z",
            "end": "2026-12-19T02:01:00Z",
            "ran": True,
            "note": note,
        }

    log = tmp_path / "log.csv"
    log.write_text(
        "Execution Time (UTC),Technique,Test Number,ExitCode\n"
        "2026-12-18T02:00:30Z,T1105,1,7\n"  # from an earlier run
        "2026-12-19T02:00:30Z,T1105,1,0\n"
        "2026-12-19T02:00:00Z,T1105,2,6\n",
        "utf-8-sig",
    )
    attacks = {"tests": [ran(1), ran(2), ran(3, "Error: Access is denied")]}
    coverage.annotate(attacks, coverage.exit_codes(log))
    first, second, third = attacks["tests"]
    assert first["ran"] and first["note"] == ""
    assert second["ran"] and second["note"] == "Ended with exit code 6"
    assert not third["ran"] and third["note"].startswith("Blocked")
