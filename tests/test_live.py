"""Collectors against the real operating system.

These report only processes and sockets created here, not the rest of the computer.
"""

import hashlib
import os
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

from agent.collectors.autostart import autostart_sources
from agent.collectors.file import FileCollector
from agent.collectors.network import NetworkCollector
from agent.collectors.process import ProcessCollector
from agent.collectors.process_list import list_processes
from common.schema import new_event


def observe(command):
    """Run a command that waits for input and return the event data for it."""
    pids = [os.getpid()]
    collector = ProcessCollector(lambda: [p for p in list_processes() if p.pid in pids])
    assert collector.poll() == []
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
        pids.append(child.pid)
        [data] = collector.poll()
        child.communicate(b"\n")
    new_event("process", "lab", "0.1.0", data)
    assert data["pid"] == child.pid
    assert data["ppid"] == os.getpid()
    assert data["parent_name"] == psutil.Process().name()
    assert len(data["sha256"]) == 64
    assert data["user"]
    return data


def test_real_python_process():
    data = observe([sys.executable, "-c", "input()"])
    assert "input()" in data["cmdline"]


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_real_cmd_process():
    data = observe(["cmd.exe", "/d", "/c", "pause"])
    assert data["name"].lower() == "cmd.exe"
    assert data["exe_path"].lower().endswith("\\system32\\cmd.exe")
    assert data["cmdline"] == "cmd.exe /d /c pause"


def test_process_list_matches_psutil():
    me = psutil.Process()
    entry = {p.pid: p for p in list_processes()}[me.pid]
    assert (entry.name, entry.ppid) == (me.name(), me.ppid())


def test_listing_processes_is_fast():
    # It once took two seconds, which made the agent miss short-lived processes.
    started = time.perf_counter()
    list_processes()
    assert time.perf_counter() - started < 0.5


def own_connections():
    # Listing one process leaves out the pid, so add it as the full list has it.
    connections = psutil.Process().net_connections(kind="inet")
    return [SimpleNamespace(**c._asdict(), pid=os.getpid()) for c in connections]


def test_real_connection():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        collector = NetworkCollector(own_connections)
        collector.poll()
        with socket.create_connection(("127.0.0.1", port)):
            found = [d for d in collector.poll() if d["remote_port"] == port]
    [data] = found
    new_event("network", "lab", "0.1.0", data)
    assert data["process_name"] == psutil.Process().name()
    assert (data["remote_addr"], data["protocol"]) == ("127.0.0.1", "tcp")
    assert data["direction"] == "outbound"


def wait_for(poll, wanted, seconds=15):
    """Poll until an event satisfies `wanted`."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for data in poll():
            if wanted(data):
                return data
        time.sleep(0.1)
    raise AssertionError("no matching event")


def test_real_file_changes(tmp_path):
    collector = FileCollector([tmp_path])
    try:
        path = (tmp_path / "sub").resolve() / "dropped.exe"
        path.parent.mkdir()
        time.sleep(0.5)
        path.write_bytes(b"not really a program")
        data = wait_for(collector.poll, lambda d: d["path"] == str(path))
        new_event("file", "lab", "0.1.0", data)
        assert (data["action"], data["size"]) == ("create", 20)
        assert data["sha256"] == hashlib.sha256(b"not really a program").hexdigest()

        path.unlink()
        data = wait_for(collector.poll, lambda d: d["path"] == str(path))
        assert data["action"] == "delete"
    finally:
        collector.close()


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_real_autostart_sources_are_readable():
    for mechanism, read in autostart_sources().items():
        for location, value in list(read().items())[:20]:
            data = {"mechanism": mechanism, "location": location, "value": value}
            new_event("persistence", "lab", "0.1.0", {**data, "process_name": None})
