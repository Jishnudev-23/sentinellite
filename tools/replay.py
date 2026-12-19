"""Checks rules against events that the server has already stored, without running anything again.

    python -m tools.replay --database lab.db --host Windows \\
        --attacks validation/results/attacks-....json --normal validation/results/normal-....json

Use it to see what a changed rule would have caught, and which false alarms it would add. It only
reads the database. A lab run is still the real test: a replay cannot show events that the agent
did not record.
"""

import argparse
import json
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from server.engine.detector import Detector
from server.engine.rules import load_rules
from tools.coverage import ROOT, annotate, evaluate, exit_codes, in_window, load, parse_time


def stored_events(database: Path, host: str) -> Iterator[tuple[datetime, str, dict]]:
    address = f"{database.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(address, uri=True)) as connection:
        query = "SELECT timestamp, event_type, data FROM events WHERE host_id = ? ORDER BY id"
        for stamp, event_type, data in connection.execute(query, (host,)):
            yield datetime.fromisoformat(stamp).replace(tzinfo=UTC), event_type, json.loads(data)


def replay(database: Path, host: str, rules: list) -> list[dict]:
    """The alerts that these rules raise, in the form that the server's API returns."""
    detector = Detector(rules)
    return [
        {"rule_id": rule.id, "event": {"timestamp": when.isoformat(), "data": data}}
        for when, event_type, data in stored_events(database, host)
        for rule in detector.check(host, event_type, when, data)
    ]


def summary(rules: list, alerts: list[dict], attacks: dict, normal: dict | None) -> str:
    listed = [{"id": rule.id, "techniques": rule.techniques} for rule in rules]
    results = [r for r in evaluate(attacks["tests"], listed, alerts) if r.ran]
    caught = [r for r in results if r.detected]
    techniques = {r.technique for r in results}
    lines = [
        f"Techniques detected: {len({r.technique for r in caught})} of {len(techniques)}",
        f"Tests detected: {len(caught)} of {len(results)}",
        "Not detected: "
        + ", ".join(f"{r.technique}-{r.number}" for r in results if not r.detected),
    ]
    # From the first test on, everything outside a test is its cleanup or the computer itself.
    begin, finish = parse_time(attacks["start"]), parse_time(attacks["end"])
    windows = [(parse_time(t["start"]), parse_time(t["end"])) for t in attacks["tests"] if t["ran"]]
    periods = {"Alerts during the run but outside its tests": (begin, finish)}
    if normal:
        periods["Alerts during normal use"] = parse_time(normal["start"]), parse_time(normal["end"])
    for label, (start, end) in periods.items():
        count = Counter(
            a["rule_id"]
            for a in alerts
            if in_window(a["event"]["timestamp"], start, end)
            and not any(in_window(a["event"]["timestamp"], *window) for window in windows)
        )
        listing = ", ".join(f"{rule} x{n}" for rule, n in sorted(count.items()))
        lines.append(f"{label}: {listing or 'none'}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--database", type=Path, required=True, help="the server's SQLite file")
    parser.add_argument("--host", required=True, help="the agent's host_id")
    parser.add_argument("--rules", type=Path, default=ROOT / "rules")
    parser.add_argument("--attacks", type=Path, required=True, help="result file of the attacks")
    parser.add_argument("--log", type=Path, help="Atomic Red Team's execution log")
    parser.add_argument("--normal", type=Path, help="result file of the normal-use run")
    args = parser.parse_args(argv)
    rules = load_rules(args.rules)
    attacks = load(args.attacks)
    annotate(attacks, exit_codes(args.log))
    print(summary(rules, replay(args.database, args.host, rules), attacks, load(args.normal)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
