"""Tests for the agent's response actions. Nothing here changes the firewall: netsh is faked."""

import ipaddress
import json
import subprocess
import sys
import time
from datetime import UTC, datetime

import psutil
import pytest

from agent import response
from agent.response import Responder, block_ranges

SERVER = "http://127.0.0.1:8000"


class FakeRunner:
    """Records commands instead of running them."""

    def __init__(self, fail=False):
        self.commands = []
        self.fail = fail

    def __call__(self, command, check=False, **_):
        self.commands.append(command)
        if self.fail and check:
            raise subprocess.CalledProcessError(1, command)
        return subprocess.CompletedProcess(command, 0, "", "")


def responder(tmp_path, mode="enabled", platform="win32", runner=None):
    return Responder(
        mode,
        tmp_path / "quarantine",
        tmp_path / "state",
        SERVER,
        run=runner or FakeRunner(),
        platform=platform,
    )


def now():
    return datetime.now(UTC).isoformat()


@pytest.fixture
def sleeper():
    """A harmless process of our own to end."""
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    yield process
    process.kill()
    process.wait()


def kill_command(process, command_id=1, **changes):
    arguments = {"pid": process.pid, "name": psutil.Process(process.pid).name()}
    arguments |= {"exe_path": None, "seen_at": now(), **changes}
    return {"id": command_id, "action": "kill_process", "arguments": arguments}


# Processes


def test_dry_run_only_says_what_it_would_do(tmp_path, sleeper):
    result = responder(tmp_path, "dry_run").handle(kill_command(sleeper))
    assert result["status"] == "dry_run"
    assert "would end" in result["detail"]
    assert sleeper.poll() is None


def test_enabled_kill_ends_the_process(tmp_path, sleeper):
    result = responder(tmp_path).handle(kill_command(sleeper))
    assert result["status"] == "done", result
    assert sleeper.wait(5) is not None


def test_reused_process_id_is_not_killed(tmp_path, sleeper):
    renamed = responder(tmp_path).handle(kill_command(sleeper, name="evil.exe"))
    assert renamed["status"] == "refused"
    assert "now belongs to" in renamed["detail"]
    old_alert = datetime.fromtimestamp(time.time() - 3600, UTC).isoformat()
    later = responder(tmp_path).handle(kill_command(sleeper, 2, seen_at=old_alert))
    assert later["status"] == "refused"
    assert "another process" in later["detail"]
    assert sleeper.poll() is None


def test_agent_itself_and_system_processes_are_never_killed(tmp_path, monkeypatch):
    me = psutil.Process()
    agent = {"pid": me.pid, "name": me.name(), "exe_path": None, "seen_at": now()}
    result = responder(tmp_path).handle({"id": 1, "action": "kill_process", "arguments": agent})
    assert result["status"] == "refused"
    system = {**agent, "pid": 4, "name": "System"}
    assert (
        responder(tmp_path).handle({"id": 2, "action": "kill_process", "arguments": system})[
            "status"
        ]
        == "refused"
    )


def test_protected_process_name_is_refused(tmp_path, sleeper, monkeypatch):
    name = psutil.Process(sleeper.pid).name().lower()
    monkeypatch.setattr(response, "PROTECTED_PROCESSES", frozenset({name}))
    result = responder(tmp_path).handle(kill_command(sleeper))
    assert result["status"] == "refused"
    assert sleeper.poll() is None


def test_exited_process_is_reported(tmp_path, sleeper):
    command = kill_command(sleeper)
    sleeper.kill()
    sleeper.wait()
    assert "already exited" in responder(tmp_path).handle(command)["detail"]


# Files


@pytest.fixture
def flagged(tmp_path):
    path = tmp_path / "Downloads" / "photo.jpg"
    path.parent.mkdir()
    path.write_bytes(b"MZ harmless test file")
    return path


def quarantine_command(path, command_id=7, sha256=None):
    digest = sha256 or response._sha256(path)
    return {
        "id": command_id,
        "action": "quarantine_file",
        "arguments": {"path": str(path), "sha256": digest},
    }


def test_quarantine_moves_the_file_keeps_its_hash_and_can_restore(tmp_path, flagged):
    agent = responder(tmp_path)
    digest = response._sha256(flagged)
    result = agent.handle(quarantine_command(flagged))
    assert result["status"] == "done", result
    assert result["sha256"] == digest
    assert not flagged.exists()
    stored = tmp_path / "quarantine" / "7.bin"
    assert response._sha256(stored) == digest
    record = json.loads((tmp_path / "quarantine" / "7.json").read_text())
    assert record["path"] == str(flagged)
    icacls = [c for c in agent._run.commands if c[0] == "icacls"]
    assert "/inheritance:r" in icacls[0]  # the folder keeps only its own permissions
    assert icacls[1] == ["icacls", str(stored), "/reset"]  # the file inherits them

    restored = agent.handle({"id": 8, "action": "restore_file", "arguments": {"item": 7}})
    assert restored["status"] == "done", restored
    assert response._sha256(flagged) == digest
    assert not stored.exists()


def test_dry_run_quarantine_leaves_the_file(tmp_path, flagged):
    result = responder(tmp_path, "dry_run").handle(quarantine_command(flagged))
    assert result["status"] == "dry_run"
    assert flagged.exists()
    assert not (tmp_path / "quarantine").exists()


def test_changed_file_is_not_quarantined(tmp_path, flagged):
    result = responder(tmp_path).handle(quarantine_command(flagged, sha256="0" * 64))
    assert result["status"] == "refused"
    assert flagged.exists()


@pytest.mark.parametrize("where", ["windows", "agent", "relative", "missing", "folder"])
def test_unsafe_files_are_refused(tmp_path, monkeypatch, where):
    agent = responder(tmp_path)
    system = tmp_path / "Windows"
    system.mkdir()
    (system / "kernel.dll").write_bytes(b"x")
    monkeypatch.setattr(agent, "_protected", [*agent._protected, system])
    path = {
        "windows": system / "kernel.dll",
        "agent": response.ROOT / "agent" / "response.py",
        "relative": "a.exe",
        "missing": tmp_path / "missing.exe",
        "folder": tmp_path,
    }[where]
    command = {
        "id": 1,
        "action": "quarantine_file",
        "arguments": {"path": str(path), "sha256": None},
    }
    assert agent.handle(command)["status"] == "refused"


def test_restore_does_not_overwrite_a_new_file(tmp_path, flagged):
    agent = responder(tmp_path)
    agent.handle(quarantine_command(flagged))
    flagged.write_text("new file")
    result = agent.handle({"id": 8, "action": "restore_file", "arguments": {"item": 7}})
    assert result["status"] == "refused"
    assert flagged.read_text() == "new file"


# Isolation


def test_block_ranges_leave_out_exactly_the_allowed_addresses():
    ranges = block_ranges(["192.168.56.1"])
    v4 = [r for r in ranges if "." in r]
    assert v4 == [
        "0.0.0.0-126.255.255.255",
        "128.0.0.0-192.168.56.0",
        "192.168.56.2-255.255.255.255",
    ]
    v6 = [r for r in ranges if ":" in r]
    assert v6 == ["::-::", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
    for text in ranges:
        first, last = (ipaddress.ip_address(part) for part in text.split("-"))
        assert first <= last


def test_isolation_in_dry_run_runs_nothing_and_lists_the_commands(tmp_path):
    runner = FakeRunner()
    result = responder(tmp_path, "dry_run", runner=runner).handle(
        {"id": 1, "action": "isolate_host", "arguments": {}}
    )
    assert result["status"] == "dry_run"
    assert runner.commands == []
    assert "netsh advfirewall export" in result["detail"]
    assert "action=block" in result["detail"]
    assert '"name=SentinelLite isolation"' in result["detail"]


def test_isolation_keeps_the_server_reachable_and_release_undoes_it(tmp_path):
    runner = FakeRunner()
    agent = responder(tmp_path, runner=runner)
    result = agent.handle({"id": 1, "action": "isolate_host", "arguments": {}})
    assert result["status"] == "done", result
    assert agent.status()["isolated"] is True
    rules = [c for c in runner.commands if "add" in c]
    assert len(rules) == 4  # tcp and udp, in and out
    assert all("remoteip=" in " ".join(rule) for rule in rules)
    assert all(
        "127.0.0.1" not in part for rule in rules for part in rule if part.startswith("remoteip")
    )
    assert runner.commands[0][:3] == ["netsh", "advfirewall", "export"]

    runner.commands.clear()
    (tmp_path / "state" / "firewall-before.wfw").write_text("backup")
    released = agent.handle({"id": 2, "action": "release_host", "arguments": {}})
    assert released["status"] == "done", released
    assert runner.commands[0][:3] == ["netsh", "advfirewall", "import"]
    assert agent.status()["isolated"] is False


def test_failed_firewall_command_is_reported(tmp_path):
    agent = responder(tmp_path, runner=FakeRunner(fail=True))
    result = agent.handle({"id": 1, "action": "isolate_host", "arguments": {}})
    assert result["status"] == "failed"
    assert agent.status()["isolated"] is False


def test_isolation_is_refused_off_windows_and_without_a_server(tmp_path):
    linux = responder(tmp_path, platform="linux")
    assert linux.handle({"id": 1, "action": "isolate_host", "arguments": {}})["status"] == "refused"
    nowhere = Responder(
        "enabled", tmp_path / "q", tmp_path / "s", None, run=FakeRunner(), platform="win32"
    )
    assert (
        nowhere.handle({"id": 1, "action": "isolate_host", "arguments": {}})["status"] == "refused"
    )


# Commands


def test_a_command_is_never_carried_out_twice_even_after_a_restart(tmp_path, flagged):
    first = responder(tmp_path, "dry_run").handle(quarantine_command(flagged))
    assert first["status"] == "dry_run"
    again = responder(tmp_path).handle(quarantine_command(flagged))
    assert again["status"] == "refused"
    assert flagged.exists()


@pytest.mark.parametrize(
    "command",
    [
        {"id": 1, "action": "format_disk", "arguments": {}},
        {"id": 2, "action": "kill_process", "arguments": {}},
    ],
)
def test_unknown_or_incomplete_commands_are_refused(tmp_path, command):
    assert responder(tmp_path).handle(command)["status"] == "refused"


def test_malformed_command_is_ignored(tmp_path):
    assert responder(tmp_path).handle({"id": "1", "action": "kill_process"}) is None


def test_unknown_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        responder(tmp_path, mode="maybe")
