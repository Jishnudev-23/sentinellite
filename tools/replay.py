"""Checks rules against events that the server has already stored, without running anything again.

    python -m tools.replay --database lab.db --host Windows \\
        --attacks validation/results/attacks-....json --normal validation/results/normal-....json

Use it to see what a changed rule would have caught, and which false alarms it would add. It only
reads the database. A lab run is still the real test: a replay cannot show events that the agent
did not record.

With --agent-log it also takes the events that are only in the agent's own log, for example because
the server was older than the agent and refused them. With --out it writes the full report.
"""

import argparse
import json
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from common.schema import parse_event
from server.engine.detector import Detector
from server.engine.rules import load_rules
from tools.coverage import (
    ROOT,
    annotate,
    evaluate,
    exit_codes,
    in_window,
    latency,
    load,
    parse_time,
    render,
)

Event = tuple[datetime, str, dict]


def connect(database: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)


def stored_events(database: Path, host: str) -> Iterator[Event]:
    with closing(connect(database)) as connection:
        query = "SELECT timestamp, event_type, data FROM events WHERE host_id = ? ORDER BY id"
        for stamp, event_type, data in connection.execute(query, (host,)):
            yield datetime.fromisoformat(stamp).replace(tzinfo=UTC), event_type, json.loads(data)


def refused_events(database: Path, host: str, agent_log: Path) -> list[Event]:
    """Events of this host in the agent's log that the server does not have."""
    with closing(connect(database)) as connection:
        query = "SELECT event_id FROM events WHERE host_id = ?"
        known = {event_id for (event_id,) in connection.execute(query, (host,))}
    found = []
    with agent_log.open("rb") as lines:
        for line in lines:
            try:
                event = parse_event(line.decode("utf-8"))
            except ValueError:
                continue  # for example a line that was being written during the copy
            if event.host_id == host and str(event.event_id) not in known:
                data = event.data.model_dump(mode="json")
                found.append((event.timestamp.astimezone(UTC), event.event_type, data))
    return found


def replay(database: Path, host: str, rules: list, extra: list[Event] | None = None) -> list[dict]:
    """The alerts that these rules raise, in the form that the server's API returns."""
    detector = Detector(rules)
    events: Iterable[Event] = stored_events(database, host)
    if extra:  # put them where they belong in time
        events = sorted([*events, *extra], key=lambda event: event[0])
    return [
        {"rule_id": rule.id, "event": {"timestamp": when.isoformat(), "data": data}}
        for when, event_type, data in events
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


def report(
    database: Path,
    host: str,
    rules: list,
    alerts: list[dict],
    attacks: dict,
    normal: dict | None,
    extra: int,
) -> str:
    """The same report as tools/coverage.py, saying that the alerts are from a replay."""
    listed = [{"id": r.id, "title": r.title, "techniques": r.techniques} for r in rules]
    periods = [(parse_time(p["start"]), parse_time(p["end"])) for p in (attacks, normal) if p]
    with closing(connect(database)) as connection:
        query = "SELECT timestamp, received_at FROM events WHERE host_id = ?"
        delays = latency(
            {"timestamp": stamp, "received_at": received}
            for stamp, received in connection.execute(query, (host,))
            if any(in_window(stamp, *period) for period in periods)
        )
    false_positives = None
    if normal:
        false_positives = Counter(
            a["rule_id"] for a in alerts if in_window(a["event"]["timestamp"], *periods[1])
        )
    note = (
        "**The alerts are from a replay:** `tools/replay.py` ran the rules over the events "
        "recorded in this run. They are not the alerts that the server raised at the time."
    )
    if extra:
        note += (
            f" {extra} of the events are from the agent's own log, as the server had refused them."
        )
    return render(
        listed,
        evaluate(attacks["tests"], listed, alerts),
        attacks,
        normal,
        false_positives,
        {rule["id"]: rule["title"] for rule in listed},
        {"latency": delays},
        note,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--database", type=Path, required=True, help="the server's SQLite file")
    parser.add_argument("--host", required=True, help="the agent's host_id")
    parser.add_argument("--rules", type=Path, default=ROOT / "rules")
    parser.add_argument("--attacks", type=Path, required=True, help="result file of the attacks")
    parser.add_argument("--log", type=Path, help="Atomic Red Team's execution log")
    parser.add_argument("--normal", type=Path, help="result file of the normal-use run")
    parser.add_argument("--agent-log", type=Path, help="the agent's log, for events it only has")
    parser.add_argument("--out", type=Path, help="also write the report, such as docs/coverage.md")
    args = parser.parse_args(argv)
    rules = load_rules(args.rules)
    attacks = load(args.attacks)
    annotate(attacks, exit_codes(args.log))
    normal = load(args.normal)
    extra = refused_events(args.database, args.host, args.agent_log) if args.agent_log else []
    if args.agent_log:
        print(f"Events only in the agent's log: {len(extra)}")
    alerts = replay(args.database, args.host, rules, extra)
    print(summary(rules, alerts, attacks, normal))
    if args.out:
        text = report(args.database, args.host, rules, alerts, attacks, normal, len(extra))
        args.out.write_text(text, "utf-8", newline="\n")
        print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
