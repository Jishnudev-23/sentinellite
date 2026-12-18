"""Tests for the event queue and for sending it to a real local server."""

import socket
import threading
import time

import pytest
import uvicorn
from conftest import ENROLL_KEY, make_event

from agent import event_log as event_log_module
from agent import transport
from agent.config import AgentConfig
from agent.event_log import EventLog
from agent.transport import ENROLL_KEY_VARIABLE, Sender, TransportError

BIG = 10**6


class LocalServer:
    """The real server on a free port, which can be stopped and started again."""

    def __init__(self, app):
        self._app = app
        with socket.create_server(("127.0.0.1", 0)) as probe:
            self.port = probe.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._server = None

    def start(self):
        config = uvicorn.Config(self._app, port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run)
        self._thread.start()
        while not self._server.started:
            assert self._thread.is_alive()
            time.sleep(0.01)

    def stop(self):
        if self._server:
            self._server.should_exit = True
            self._server.force_exit = True
            self._thread.join()
            self._server = None


@pytest.fixture
def server(app):
    server = LocalServer(app)
    server.start()
    yield server
    server.stop()


@pytest.fixture
def log(tmp_path):
    return EventLog(tmp_path / "events.jsonl")


@pytest.fixture
def sender(server, log, tmp_path, monkeypatch):
    monkeypatch.setenv(ENROLL_KEY_VARIABLE, ENROLL_KEY)
    sender = Sender(server.url, "lab", tmp_path / "state" / "host.key", log)
    yield sender
    sender.close()


def stored(admin):
    return [e["data"]["size"] for e in reversed(admin.get("/events?limit=500").json())]


# Queue


def test_queue_returns_unsent_events_in_order(log):
    log.write([make_event(size=n) for n in range(3)])
    lines, position = log.unsent(2, BIG)
    assert len(lines) == 2
    log.mark_sent(position)
    lines, position = log.unsent(2, BIG)
    assert len(lines) == 1
    log.mark_sent(position)
    assert log.unsent(2, BIG)[0] == []


def test_queue_remembers_its_position_after_a_restart(log):
    log.write([make_event()])
    log.mark_sent(log.unsent(9, BIG)[1])
    log.write([make_event(size=7)])
    [line] = EventLog(log.path).unsent(9, BIG)[0]
    assert b'"size":7' in line


def test_queue_limits_batch_size_but_always_makes_progress(log):
    log.write([make_event(), make_event()])
    assert len(log.unsent(9, 1)[0]) == 1


def test_queue_survives_the_log_being_deleted_or_emptied(log):
    log.write([make_event(), make_event()])
    log.mark_sent(log.unsent(9, BIG)[1])
    log.path.write_bytes(b"")
    log.write([make_event()])
    assert len(log.unsent(9, BIG)[0]) == 1


@pytest.mark.parametrize("saved", ["nonsense", "-1", "999999"])
def test_damaged_position_means_sending_again(log, saved):
    log.write([make_event()])
    log.position_path.write_text(saved)
    assert len(EventLog(log.path).unsent(9, BIG)[0]) == 1


def test_large_log_is_emptied_only_when_everything_is_sent(log, monkeypatch):
    monkeypatch.setattr(event_log_module, "MAX_SENT_LOG_BYTES", 10)
    log.write([make_event(), make_event()])
    log.mark_sent(log.unsent(1, BIG)[1])
    assert log.path.stat().st_size > 0
    log.mark_sent(log.unsent(1, BIG)[1])
    assert log.path.stat().st_size == 0
    log.write([make_event()])
    assert len(log.unsent(9, BIG)[0]) == 1


# Sending


def test_agent_enrolls_once_and_sends(sender, log, admin, tmp_path, monkeypatch):
    log.write([make_event(size=1), make_event(size=2)])
    sender.send_pending()
    assert stored(admin) == [1, 2]
    monkeypatch.delenv(ENROLL_KEY_VARIABLE)  # only needed the first time
    again = Sender(sender._server_url, "lab", tmp_path / "state" / "host.key", log)
    log.write([make_event(size=3)])
    again.send_pending()
    again.close()
    assert stored(admin) == [1, 2, 3]


def test_large_backlog_is_sent_in_batches(sender, log, admin, monkeypatch):
    monkeypatch.setattr(transport, "MAX_BATCH_EVENTS", 10)
    log.write([make_event(size=n) for n in range(25)])
    sender.send_pending()
    assert stored(admin) == list(range(25))


def test_outage_loses_and_repeats_nothing(sender, server, log, admin, caplog):
    log.write([make_event(size=1)])
    sender.try_send()
    server.stop()
    log.write([make_event(size=2)])
    delays = [sender.try_send() for _ in range(4)]
    assert 1 <= delays[0] <= 2
    assert 8 <= delays[3] <= 16
    assert caplog.text.count("cannot reach") == 1
    server.start()
    assert sender.try_send() == transport.SEND_INTERVAL
    assert stored(admin) == [1, 2]


def test_lost_confirmation_does_not_store_events_twice(sender, log, admin):
    log.write([make_event(size=1)])
    sender.send_pending()
    log.position_path.unlink()  # as if the agent crashed before noting the success
    sender._log = EventLog(log.path)
    sender.send_pending()
    assert stored(admin) == [1]


def test_damaged_line_is_skipped(sender, log, admin):
    log.write([make_event(size=1)])
    with open(log.path, "ab") as file:
        file.write(b'{"half')
    sender._log = EventLog(log.path)  # restart after the crash
    sender._log.write([make_event(size=2)])
    sender.send_pending()
    assert stored(admin) == [1, 2]


def test_quiet_agent_sends_heartbeats_but_not_constantly(sender, monkeypatch):
    batches = []
    original = sender._send_batch
    monkeypatch.setattr(sender, "_send_batch", lambda *a: (batches.append(a[1]), original(*a)))
    sender.send_pending()
    sender.send_pending()
    assert batches == [[]]
    monkeypatch.setattr(transport, "HEARTBEAT_SECONDS", 0)
    sender.send_pending()
    assert batches == [[], []]


def test_one_connection_is_reused(sender, log):
    sender.send_pending()
    connection = sender._connection.sock
    log.write([make_event()])
    sender.send_pending()
    assert sender._connection.sock is connection


def test_missing_enrollment_key_is_explained(sender, monkeypatch):
    monkeypatch.delenv(ENROLL_KEY_VARIABLE)
    with pytest.raises(TransportError, match=ENROLL_KEY_VARIABLE):
        sender.send_pending()


def test_refused_enrollment_keeps_events_and_hides_the_key(sender, log, monkeypatch, caplog):
    monkeypatch.setenv(ENROLL_KEY_VARIABLE, "wrong-key")
    log.write([make_event()])
    sender.try_send()
    assert "401" in caplog.text
    assert "wrong-key" not in caplog.text
    assert len(log.unsent(9, BIG)[0]) == 1


@pytest.mark.parametrize(
    "url", ["192.168.56.1:8000", "ftp://host", "http://", "http://host:99999", "http://host/path"]
)
def test_bad_server_urls_are_rejected(url):
    with pytest.raises(ValueError):
        AgentConfig(server_url=url)


# Response commands and key rotation (Phase 7)


def responder_for(tmp_path, server, mode="enabled"):
    from agent.response import Responder

    return Responder(mode, tmp_path / "quarantine", tmp_path / "agent-state", server.url)


@pytest.fixture
def responding(server, log, tmp_path, monkeypatch):
    monkeypatch.setenv(ENROLL_KEY_VARIABLE, ENROLL_KEY)
    sender = Sender(
        server.url, "lab", tmp_path / "state" / "host.key", log, responder_for(tmp_path, server)
    )
    yield sender
    sender.close()


def disguised_file(tmp_path):
    from agent.util import FileHasher

    path = tmp_path / "Downloads" / "report.pdf"
    path.parent.mkdir()
    path.write_bytes(b"MZ harmless test file")
    digest = FileHasher().sha256(str(path))
    return path, make_event(path=str(path), sha256=digest, size=path.stat().st_size)


def test_alert_leads_to_quarantine_when_response_is_enabled(responding, log, admin, tmp_path):
    path, event = disguised_file(tmp_path)
    log.write([event])
    responding.send_pending()  # events go up, the alert asks for quarantine, the agent does it
    assert not path.exists()
    assert (tmp_path / "quarantine" / "1.bin").read_bytes() == b"MZ harmless test file"
    responding.send_pending()  # reports the result
    action = admin.get("/actions").json()[0]
    assert (action["action"], action["status"]) == ("quarantine_file", "done")
    kinds = [entry["kind"] for entry in admin.get("/evidence").json()]
    assert kinds == ["quarantined", "flagged"]
    host = admin.get("/hosts").json()[0]
    assert (host["response_mode"], host["integrity"]) == ("enabled", "verified")


def test_dry_run_agent_leaves_the_file(server, log, admin, tmp_path, monkeypatch):
    monkeypatch.setenv(ENROLL_KEY_VARIABLE, ENROLL_KEY)
    responder = responder_for(tmp_path, server, "dry_run")
    sender = Sender(server.url, "lab", tmp_path / "state" / "host.key", log, responder)
    path, event = disguised_file(tmp_path)
    log.write([event])
    sender.send_pending()
    sender.send_pending()
    sender.close()
    assert path.exists()
    action = admin.get("/actions").json()[0]
    assert action["status"] == "dry_run"
    assert action["detail"].startswith("Dry run: would move")


def test_commands_without_the_servers_signature_are_ignored(responding, log, tmp_path, monkeypatch):
    path, event = disguised_file(tmp_path)
    log.write([event])
    monkeypatch.setattr(transport, "verify_reply", lambda *args: False)
    with pytest.raises(TransportError, match="not signed"):
        responding.send_pending()
    assert path.exists()


def test_agent_rotates_its_key_when_it_is_old(responding, log, admin, tmp_path, monkeypatch):
    key_path = tmp_path / "state" / "host.key"
    responding.send_pending()
    first = key_path.read_text()
    monkeypatch.setattr(responding, "_rotate_after", 0.001)
    time.sleep(0.01)
    responding.send_pending()
    second = key_path.read_text()
    assert second != first
    assert len(second) == 64
    monkeypatch.setattr(responding, "_rotate_after", None)
    log.write([make_event(size=5)])
    responding.send_pending()  # signed with the new key, which the server now takes as the key
    assert stored(admin) == [5]
    assert not key_path.with_name("host.key.new").exists()


def test_people_can_ask_for_a_new_key(responding, admin, tmp_path):
    key_path = tmp_path / "state" / "host.key"
    responding.send_pending()
    first = key_path.read_text()
    admin.post("/actions", json={"action": "rotate_key", "host_id": "lab"})
    responding.send_pending()
    assert key_path.read_text() != first
    responding.send_pending()
    assert admin.get("/actions").json()[0]["status"] == "done"
