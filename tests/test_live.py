"""Collectors against the real operating system.

These look only at processes and sockets created here, never at the rest of the
computer, so they are safe to run outside the lab VM.
"""

import os
import socket
import subprocess
import sys
from types import SimpleNamespace

import psutil
import pytest

from agent.collectors.network import NetworkCollector
from agent.collectors.process import ProcessCollector
from common.schema import new_event


def observe(command):
    """Run a command that waits for input and return the event data for it."""
    pids = [os.getpid()]
    collector = ProcessCollector(lambda: pids)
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
