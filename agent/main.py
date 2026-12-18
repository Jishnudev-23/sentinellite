"""Runs the agent: python -m agent.main [--config FILE] [--duration SECONDS]"""

import argparse
import ctypes
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError

from agent import __version__
from agent.collectors.file import FileCollector
from agent.collectors.network import NetworkCollector
from agent.collectors.persistence import PersistenceCollector
from agent.collectors.process import ProcessCollector
from agent.config import AgentConfig, load_config
from agent.event_log import EventLog
from agent.response import Responder
from agent.transport import Sender
from common.schema import Event, new_event

log = logging.getLogger("agent")


class Collector(Protocol):
    event_type: str

    def poll(self) -> list[dict[str, Any]]: ...


def collect(collector: Collector, host_id: str) -> list[Event]:
    """Poll one collector and wrap what it finds in events."""
    events = []
    for data in collector.poll():
        try:
            events.append(new_event(collector.event_type, host_id, __version__, data))
        except ValidationError as error:
            # Log which fields were wrong, not their values, which may hold secrets.
            fields = [".".join(map(str, e["loc"])) for e in error.errors()]
            log.error("dropped an invalid %s event: %s", collector.event_type, fields)
    return events


def run(
    config: AgentConfig,
    event_log: EventLog,
    jobs: list[tuple[Collector, float]],
    stop: threading.Event,
    duration: float | None = None,
    sender: Sender | None = None,
) -> int:
    """Run each (collector, seconds between polls) until stopped or out of time.

    Every collector has its own thread, so a slow one cannot make another miss activity.
    Returns the number of events written.
    """
    written = [0] * len(jobs)

    def work(index: int, collector: Collector, interval: float) -> None:
        while True:
            try:
                events = collect(collector, config.host_id)
                event_log.write(events)
                written[index] += len(events)
            except Exception:
                # Whatever went wrong, keep monitoring: a dead thread would be a blind spot.
                log.exception("%s collector failed", collector.event_type)
            if stop.wait(interval):
                return

    threads = [
        threading.Thread(target=work, args=(i, *job), name=job[0].event_type, daemon=True)
        for i, job in enumerate(jobs)
    ]
    if sender:
        threads.append(threading.Thread(target=sender.run, args=(stop,), daemon=True))
    for thread in threads:
        thread.start()
    deadline = None if duration is None else time.monotonic() + duration
    try:
        # Short waits, because Windows cannot interrupt a long one with Ctrl+C.
        while not stop.is_set() and (deadline is None or time.monotonic() < deadline):
            stop.wait(0.2)
    finally:
        stop.set()
        for thread in threads:
            thread.join()
        if sender:
            sender.try_send()  # whatever was found since the last time
            sender.close()
    return sum(written)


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
    event_log = EventLog(config.log_path)
    sender = None
    if config.server_url:
        log.info("sending events to %s", config.server_url)
        if config.response_mode == "enabled":
            log.warning(
                "response actions are ENABLED: commands from the server will be carried out"
            )
        else:
            log.info("response actions are in dry run: they are only simulated")
        responder = Responder(
            config.response_mode,
            config.quarantine_path,
            config.state_path,
            config.server_url,
            protected=[
                *event_log.files(),
                config.host_key_path,
            ],  # its own files, not their folders
        )
        sender = Sender(
            config.server_url,
            config.host_id,
            config.host_key_path,
            event_log,
            responder,
            config.key_rotation_days * 86400 or None,
        )
    own_folders = [config.quarantine_path, config.state_path]
    files = FileCollector(config.watch_paths, ignore=event_log.files(), ignore_folders=own_folders)
    jobs: list[tuple[Collector, float]] = [
        (ProcessCollector(), config.poll_interval),
        (NetworkCollector(), config.poll_interval),
        (files, config.poll_interval),
        (PersistenceCollector(), config.persistence_interval),
    ]
    try:
        written = run(config, event_log, jobs, threading.Event(), args.duration, sender)
        log.info("stopped after writing %d events", written)
    except KeyboardInterrupt:
        log.info("stopped")
    finally:
        files.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
