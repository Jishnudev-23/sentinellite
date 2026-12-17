"""Tests for agent settings, the event log, helpers and the main loop."""

import threading
from pathlib import Path

import psutil
import pytest

from agent import main as agent_main
from agent import util
from agent.config import AgentConfig, default_host_id, load_config
from common.schema import parse_event

NETWORK_DATA = {
    "pid": 10,
    "process_name": "curl.exe",
    "local_addr": "10.0.0.1",
    "remote_addr": "10.0.0.2",
    "remote_port": 443,
    "protocol": "tcp",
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


@pytest.fixture
def config(tmp_path):
    return AgentConfig(host_id="lab", log_path=tmp_path / "new" / "e.jsonl", poll_interval=0.1)


def read_log(config):
    return [parse_event(line) for line in config.log_path.read_text("utf-8").splitlines()]


def test_events_are_written_as_json_lines_and_appended(config):
    for _ in range(2):
        collector = FakeCollector([NETWORK_DATA, NETWORK_DATA])
        assert agent_main.run(config, [collector], threading.Event(), duration=0) == 2
    events = read_log(config)
    assert len(events) == 4
    assert {e.host_id for e in events} == {"lab"}


def test_failing_collector_does_not_stop_the_others(config):
    broken = FakeCollector(psutil.AccessDenied(1), OSError("boom"))
    working = FakeCollector([NETWORK_DATA])
    assert agent_main.run(config, [broken, working], threading.Event(), duration=0) == 1


def test_invalid_event_is_dropped_without_logging_its_values(config, caplog):
    bad = {**NETWORK_DATA, "protocol": "hunter2"}
    agent_main.run(config, [FakeCollector([bad, NETWORK_DATA])], threading.Event(), duration=0)
    assert len(read_log(config)) == 1
    assert "data.protocol" in caplog.text
    assert "hunter2" not in caplog.text


def test_stop_ends_the_loop(config):
    stop = threading.Event()
    stop.set()
    assert agent_main.run(config, [FakeCollector()], stop) == 0


def test_bad_config_exits_with_an_error(tmp_path):
    assert agent_main.main(["--config", str(tmp_path / "missing.toml")]) == 2


def test_example_config_is_valid():
    example = load_config(Path(__file__).parent.parent / "config.example.toml")
    assert example == AgentConfig()


@pytest.mark.parametrize("text", ["pol_interval = 1", "poll_interval = 0", "host_id = 'a b'", "x"])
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
