"""Network collector tests using made-up connections."""

import socket
from collections import namedtuple
from types import SimpleNamespace

import psutil
import pytest

from agent.collectors.network import NetworkCollector
from common.schema import new_event

addr = namedtuple("addr", "ip port")


def connection(pid=10, lport=5000, remote=("10.0.0.2", 443), kind=socket.SOCK_STREAM):
    return SimpleNamespace(
        pid=pid,
        type=kind,
        laddr=addr("10.0.0.1", lport),
        raddr=addr(*remote) if remote else (),
        status=psutil.CONN_ESTABLISHED if remote else psutil.CONN_LISTEN,
    )


@pytest.fixture
def connections(monkeypatch):
    def process(pid):
        if pid != 10:
            raise psutil.NoSuchProcess(pid)
        return SimpleNamespace(name=lambda: "curl.exe")

    monkeypatch.setattr(psutil, "Process", process)
    return []


@pytest.fixture
def collector(connections):
    connections.append(connection(lport=4000))
    collector = NetworkCollector(lambda: connections)
    assert collector.poll() == []  # existing connections are not reported
    return collector


def test_new_connection_is_reported_once_with_its_process(connections, collector):
    connections.append(connection())
    [data] = collector.poll()
    assert data == {
        "pid": 10,
        "process_name": "curl.exe",
        "local_addr": "10.0.0.1",
        "remote_addr": "10.0.0.2",
        "remote_port": 443,
        "protocol": "tcp",
        "direction": "outbound",
    }
    new_event("network", "lab", "0.1.0", data)
    assert collector.poll() == []


def test_listening_sockets_are_ignored(connections, collector):
    connections.append(connection(remote=None))
    assert collector.poll() == []


def test_connection_to_a_listening_port_is_inbound(connections, collector):
    connections.append(connection(lport=8000, remote=None))
    connections.append(connection(lport=8000, remote=("10.0.0.9", 50000)))
    connections.append(connection(lport=50001, remote=("10.0.0.9", 8000)))
    assert [d["direction"] for d in collector.poll()] == ["inbound", "outbound"]


def test_closing_connection_is_not_reported_again(connections, collector):
    connections.append(connection())
    collector.poll()
    connections[-1] = connection(pid=0)  # Windows does this for TIME_WAIT
    assert collector.poll() == []


@pytest.mark.parametrize("pid", [0, None])
def test_unknown_owner_is_null(connections, collector, pid):
    connections.append(connection(pid=pid))
    [data] = collector.poll()
    assert (data["pid"], data["process_name"]) == (None, None)


def test_owner_that_exited_keeps_its_pid(connections, collector):
    connections.append(connection(pid=99))
    [data] = collector.poll()
    assert (data["pid"], data["process_name"]) == (99, None)


def test_udp_and_ipv6(connections, collector):
    connections.append(connection(remote=("2001:db8::1", 53), kind=socket.SOCK_DGRAM))
    [data] = collector.poll()
    assert (data["remote_addr"], data["protocol"]) == ("2001:db8::1", "udp")
    new_event("network", "lab", "0.1.0", data)


def test_reconnecting_after_closing_is_reported(connections, collector):
    connections.append(connection())
    collector.poll()
    closed = connections.pop()
    collector.poll()
    connections.append(closed)
    assert len(collector.poll()) == 1
