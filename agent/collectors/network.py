"""Detects new network connections by comparing snapshots."""

import socket
from collections.abc import Callable, Iterable
from typing import Any

import psutil

from agent.util import MAX_NAME, clean_text


def _all_connections() -> Iterable[Any]:
    return psutil.net_connections(kind="inet")


def _process_name(pid: int | None) -> str | None:
    if pid is None:
        return None
    try:
        return clean_text(psutil.Process(pid).name(), MAX_NAME)
    except (psutil.Error, OSError):
        return None


class NetworkCollector:
    """Reports connections that appeared since the previous poll.

    The first poll records what is already connected and reports nothing. Sockets with no
    remote address (listeners, and all UDP on Windows) are not connections.
    """

    event_type = "network"

    def __init__(self, list_connections: Callable[[], Iterable[Any]] = _all_connections) -> None:
        self._list_connections = list_connections
        self._known: set[tuple] | None = None

    def poll(self) -> list[dict[str, Any]]:
        # The pid is not part of the key: Windows moves closing connections to pid 0,
        # which would make every closed connection look new.
        connections = list(self._list_connections())
        current = {
            (c.type, tuple(c.laddr), tuple(c.raddr)): c
            for c in connections
            if c.raddr and c.raddr.port
        }
        first_poll = self._known is None
        new = current.keys() - (self._known or set())
        self._known = set(current)
        if first_poll:
            return []
        # A connection that uses a port this computer listens on was opened by the other side.
        listening = {(c.type, c.laddr.port) for c in connections if c.status == psutil.CONN_LISTEN}
        return [self._describe(c, listening) for key, c in current.items() if key in new]

    @staticmethod
    def _describe(connection: Any, listening: set[tuple]) -> dict[str, Any]:
        pid = connection.pid or None  # pid 0 means the owner is already gone
        inbound = (connection.type, connection.laddr.port) in listening
        return {
            "pid": pid,
            "process_name": _process_name(pid),
            "local_addr": connection.laddr.ip,
            "remote_addr": connection.raddr.ip,
            "remote_port": connection.raddr.port,
            "protocol": "tcp" if connection.type == socket.SOCK_STREAM else "udp",
            "direction": "inbound" if inbound else "outbound",
        }
