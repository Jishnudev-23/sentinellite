"""Process collector tests using a made-up process table."""

import hashlib
import sys

import psutil
import pytest

from agent.collectors.process import ProcessCollector
from agent.collectors.process_list import ProcessEntry
from common.schema import new_event


class FakeProcess:
    """One running process: what the snapshot lists and what psutil can read."""

    def __init__(self, pid, name, ppid=1, created=100.0, **attributes):
        self.entry = ProcessEntry(pid, ppid, name, created)
        self._values = {
            "exe": f"/bin/{name}",
            "cmdline": [name],
            "username": "LAB\\student",
            **attributes,
        }

    def __getattr__(self, attribute):
        value = self.__dict__["_values"][attribute]

        def getter():
            if isinstance(value, Exception):
                raise value
            return value

        return getter


@pytest.fixture
def table(monkeypatch):
    """A dict of pid -> FakeProcess that the system appears to be running."""
    processes = {}

    def lookup(pid):
        if pid not in processes:
            raise psutil.NoSuchProcess(pid)
        return processes[pid]

    monkeypatch.setattr(psutil, "Process", lookup)
    return processes


def add(table, *processes):
    table.update({p.entry.pid: p for p in processes})


@pytest.fixture
def collector(table):
    add(table, FakeProcess(1, "explorer.exe", ppid=0, created=1.0))
    collector = ProcessCollector(lambda: [p.entry for p in table.values()])
    assert collector.poll() == []  # processes already running are not reported
    return collector


def test_new_process_is_reported_once_with_its_parent(table, collector):
    add(table, FakeProcess(50, "notepad.exe", ppid=1))
    [data] = collector.poll()
    assert data == {
        "pid": 50,
        "ppid": 1,
        "name": "notepad.exe",
        "exe_path": "/bin/notepad.exe",
        "cmdline": "notepad.exe",
        "user": "LAB\\student",
        "sha256": None,
        "parent_name": "explorer.exe",
    }
    assert collector.poll() == []


def test_parent_and_child_found_in_the_same_poll(table, collector):
    add(
        table,
        FakeProcess(61, "ping.exe", ppid=60, created=101.0),
        FakeProcess(60, "cmd.exe", ppid=1, created=100.0),
    )
    parents = {d["name"]: d["parent_name"] for d in collector.poll()}
    assert parents == {"ping.exe": "cmd.exe", "cmd.exe": "explorer.exe"}


def test_parent_that_just_exited_is_still_named(table, collector):
    del table[1]
    add(table, FakeProcess(50, "cmd.exe", ppid=1))
    assert collector.poll()[0]["parent_name"] == "explorer.exe"


def test_unknown_parent_is_null(table, collector):
    add(table, FakeProcess(50, "cmd.exe", ppid=999))
    [data] = collector.poll()
    assert (data["ppid"], data["parent_name"]) == (999, None)


def test_reused_parent_pid_is_not_blamed(table, collector):
    add(
        table,
        FakeProcess(50, "child.exe", ppid=70, created=100.0),
        FakeProcess(70, "innocent.exe", ppid=1, created=200.0),
    )
    parents = {d["name"]: d["parent_name"] for d in collector.poll()}
    assert parents["child.exe"] is None


def test_real_parent_is_named_when_its_pid_was_reused(table, collector):
    add(
        table,
        FakeProcess(50, "child.exe", ppid=1, created=100.0),
        FakeProcess(1, "innocent.exe", ppid=0, created=200.0),
    )
    parents = {d["name"]: d["parent_name"] for d in collector.poll()}
    assert parents["child.exe"] == "explorer.exe"


def test_reused_pid_is_a_new_process(table, collector):
    add(table, FakeProcess(50, "first.exe", created=100.0))
    collector.poll()
    add(table, FakeProcess(50, "second.exe", created=101.0))
    assert [d["name"] for d in collector.poll()] == ["second.exe"]


def test_unreadable_details_become_null(table, collector):
    denied = psutil.AccessDenied(50)
    add(table, FakeProcess(50, "secret.exe", exe=denied, cmdline=denied, username=denied))
    [data] = collector.poll()
    assert (data["name"], data["ppid"], data["parent_name"]) == ("secret.exe", 1, "explorer.exe")
    details = ("exe_path", "cmdline", "user", "sha256")
    assert all(data[field] is None for field in details)


def test_process_that_exits_after_the_snapshot_is_still_reported(table):
    entries = []
    collector = ProcessCollector(lambda: entries)
    collector.poll()
    entries.append(ProcessEntry(50, 1, "quick.exe", 100.0))  # psutil does not know pid 50
    [data] = collector.poll()
    assert (data["name"], data["ppid"], data["exe_path"]) == ("quick.exe", 1, None)
    new_event("process", "lab", "0.1.0", data)


def test_events_are_in_start_order(table, collector):
    add(
        table,
        FakeProcess(60, "second.exe", created=20.0),
        FakeProcess(61, "first.exe", created=10.0),
    )
    assert [d["name"] for d in collector.poll()] == ["first.exe", "second.exe"]


def test_hostile_text_still_gives_a_valid_event(table, collector):
    add(table, FakeProcess(50, "bad\ud800.exe", cmdline=["x" * 40000], exe="/bin/\udfff"))
    [data] = collector.poll()
    event = new_event("process", "lab", "0.1.0", data)
    assert event.data.name == "bad?.exe"
    assert len(event.data.cmdline) == 32768
    event.model_dump_json()


def test_command_line_arguments_are_quoted(table, collector):
    add(table, FakeProcess(50, "cmd.exe", cmdline=["cmd.exe", "a b"]))
    expected = 'cmd.exe "a b"' if sys.platform == "win32" else "cmd.exe 'a b'"
    assert collector.poll()[0]["cmdline"] == expected


def test_executable_is_hashed(table, collector, tmp_path):
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"hello")
    add(table, FakeProcess(50, "tool.exe", exe=str(exe)))
    assert collector.poll()[0]["sha256"] == hashlib.sha256(b"hello").hexdigest()
