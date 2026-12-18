"""Tests for agent settings, the event log, helpers and the main loop."""

import threading
from pathlib import Path

import psutil
import pytest

from agent import main as agent_main
from agent import util
from agent.config import AgentConfig, default_host_id, load_config
from agent.event_log import EventLog
from common.schema import parse_event

NETWORK_DATA = {
    "pid": 10,
    "process_name": "curl.exe",
    "local_addr": "10.0.0.1",
    "remote_addr": "10.0.0.2",
    "remote_port": 443,
    "protocol": "tcp",
    "direction": "outbound",
}


class FakeCollector:
    event_type = "network"

    def __init__(self, *polls):
        self._polls = list(polls)

    def poll(self):
        result = self._polls.pop(0) if self._polls else []
        if isinstance(result, Exception):
            raise result
        return result


def run(config, *arguments, **options):
    return agent_main.run(config, EventLog(config.log_path), *arguments, **options)


@pytest.fixture
def config(tmp_path):
    return AgentConfig(host_id="lab", log_path=tmp_path / "new" / "e.jsonl", poll_interval=0.1)


def read_log(config):
    return [parse_event(line) for line in config.log_path.read_text("utf-8").splitlines()]


def test_events_are_written_as_json_lines_and_appended(config):
    for _ in range(2):
        collector = FakeCollector([NETWORK_DATA, NETWORK_DATA])
        assert run(config, [(collector, 0.1)], threading.Event(), duration=0) == 2
    events = read_log(config)
    assert len(events) == 4
    assert {e.host_id for e in events} == {"lab"}


def test_failing_collector_does_not_stop_the_others(config):
    broken = FakeCollector(psutil.AccessDenied(1), OSError("boom"))
    working = FakeCollector([NETWORK_DATA])
    jobs = [(broken, 0.1), (working, 0.1)]
    assert run(config, jobs, threading.Event(), duration=0) == 1


def test_collector_recovers_after_an_unexpected_error(config):
    collector = FakeCollector(RuntimeError("bug"), [NETWORK_DATA])
    assert run(config, [(collector, 0.01)], threading.Event(), duration=0.3) == 1


def test_slow_collector_does_not_hold_up_the_others(config):
    release = threading.Event()
    slow = FakeCollector()
    slow.poll = lambda: release.wait(5) and []
    quick = FakeCollector([], [], [NETWORK_DATA])
    quick_poll = quick.poll

    def poll():
        found = quick_poll()
        if found:
            release.set()  # only now may the slow one finish
        return found

    quick.poll = poll
    jobs = [(slow, 0.01), (quick, 0.01)]
    assert run(config, jobs, threading.Event(), duration=0.5) == 1
    assert release.is_set()


def test_invalid_event_is_dropped_without_logging_its_values(config, caplog):
    bad = {**NETWORK_DATA, "protocol": "hunter2"}
    collector = FakeCollector([bad, NETWORK_DATA])
    run(config, [(collector, 0.1)], threading.Event(), duration=0)
    assert len(read_log(config)) == 1
    assert "data.protocol" in caplog.text
    assert "hunter2" not in caplog.text


def test_stop_ends_the_loop(config):
    stop = threading.Event()
    stop.set()
    assert run(config, [(FakeCollector(), 0.1)], stop) == 0


def test_bad_config_exits_with_an_error(tmp_path):
    assert agent_main.main(["--config", str(tmp_path / "missing.toml")]) == 2


def test_example_config_is_valid():
    example = load_config(Path(__file__).parent.parent / "config.example.toml")
    assert example == AgentConfig()


def test_response_actions_are_only_simulated_unless_enabled():
    assert AgentConfig().response_mode == "dry_run"
    assert AgentConfig(response_mode="enabled").response_mode == "enabled"
    with pytest.raises(ValueError):
        AgentConfig(response_mode="on")


@pytest.mark.parametrize(
    "text",
    ["pol_interval = 1", "poll_interval = 0", "host_id = 'a b'", "x", "key_rotation_days = -1"],
)
def test_bad_settings_are_rejected(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(ValueError):
        load_config(path)


def test_default_host_id_is_made_safe(monkeypatch):
    monkeypatch.setattr("socket.gethostname", lambda: "Bob's PC")
    assert default_host_id() == "Bob-s-PC"


def test_hash_is_refreshed_when_the_file_changes(tmp_path):
    path = tmp_path / "a.exe"
    hasher = util.FileHasher()
    path.write_bytes(b"one")
    first = hasher.sha256(str(path))
    assert hasher.sha256(str(path)) == first
    path.write_bytes(b"three")
    assert hasher.sha256(str(path)) != first


def test_unhashable_files_give_null(tmp_path, monkeypatch):
    hasher = util.FileHasher()
    assert hasher.sha256(None) is None
    assert hasher.sha256(str(tmp_path / "missing")) is None
    assert hasher.sha256(str(tmp_path)) is None
    monkeypatch.setattr(util, "MAX_HASH_BYTES", 2)
    (tmp_path / "big").write_bytes(b"123")
    assert hasher.sha256(str(tmp_path / "big")) is None
