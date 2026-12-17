"""Runs the agent: python -m agent.main [--config FILE] [--duration SECONDS]"""

import argparse
import ctypes
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any, Protocol

import psutil
from pydantic import ValidationError

from agent import __version__
from agent.collectors.network import NetworkCollector
from agent.collectors.process import ProcessCollector
from agent.config import AgentConfig, load_config
from agent.event_log import EventLog
from common.schema import Event, new_event

log = logging.getLogger("agent")


class Collector(Protocol):
    event_type: str

    def poll(self) -> list[dict[str, Any]]: ...


def collect(collector: Collector, host_id: str) -> list[Event]:
    """Poll one collector. Its problems are logged and never stop the agent."""
    try:
        found = collector.poll()
    except (psutil.Error, OSError) as error:
        log.error("%s collector failed: %s", collector.event_type, error)
        return []
    events = []
    for data in found:
        try:
            events.append(new_event(collector.event_type, host_id, __version__, data))
        except ValidationError as error:
            # Log which fields were wrong, not their values, which may hold secrets.
            fields = [".".join(map(str, e["loc"])) for e in error.errors()]
            log.error("dropped an invalid %s event: %s", collector.event_type, fields)
    return events


def run(
    config: AgentConfig,
    collectors: list[Collector],
    stop: threading.Event,
    duration: float | None = None,
) -> int:
    """Poll until stopped or out of time. Returns the number of events written."""
    event_log = EventLog(config.log_path)
    deadline = None if duration is None else time.monotonic() + duration
    written = 0
    while True:
        for collector in collectors:
            events = collect(collector, config.host_id)
            event_log.write(events)
            written += len(events)
        if deadline is not None and time.monotonic() >= deadline:
            return written
        if stop.wait(config.poll_interval):
            return written


def is_limited_windows_user() -> bool:
    return sys.platform == "win32" and not ctypes.windll.shell32.IsUserAnAdmin()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent", description="SentinelLite endpoint agent")
    parser.add_argument("--config", type=Path, help="TOML settings file")
    parser.add_argument("--duration", type=float, help="stop after this many seconds")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    try:
        config = load_config(args.config)
    except (OSError, ValueError) as error:
        log.error("cannot load the config: %s", error)
        return 2

    if is_limited_windows_user():
        log.warning("not running as administrator: some process details will be null")
    log.info("monitoring %s, writing to %s", config.host_id, config.log_path.resolve())
    log.info("press Ctrl+C to stop")
    try:
        written = run(
            config, [ProcessCollector(), NetworkCollector()], threading.Event(), args.duration
        )
        log.info("stopped after writing %d events", written)
    except KeyboardInterrupt:
        log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
