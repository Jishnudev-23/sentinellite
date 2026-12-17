"""Enrolls with the server and sends it the event log, signed, in batches."""

import http.client
import json
import logging
import os
import random
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent import __version__
from agent.event_log import EventLog
from common.signing import ENROLL_HEADER, HOST_HEADER, SIGNATURE_HEADER, TIME_HEADER, sign

log = logging.getLogger(__name__)

ENROLL_KEY_VARIABLE = "SENTINEL_ENROLL_KEY"
MAX_BATCH_EVENTS = 500  # the server's limit
MAX_BATCH_BYTES = 1024 * 1024
SEND_INTERVAL = 2.0
HEARTBEAT_SECONDS = 30.0
MAX_RETRY_SECONDS = 60.0
TIMEOUT_SECONDS = 10.0


class TransportError(Exception):
    """The server could not be reached or refused the request."""


class Sender:
    """Sends events in order. An event counts as sent only once the server confirms it."""

    def __init__(self, server_url: str, host_id: str, key_path: Path, event_log: EventLog) -> None:
        url = urlsplit(server_url)
        self._secure = url.scheme == "https"
        self._address = url.hostname or "", url.port
        self._server_url = server_url
        self._host_id = host_id
        self._key_path = key_path
        self._log = event_log
        self._connection: http.client.HTTPConnection | None = None
        self._last_contact = float("-inf")
        self._failures = 0

    # Connection

    def _request(self, path: str, body: bytes, headers: dict[str, str]) -> dict[str, Any]:
        """POST over one lasting connection.

        Besides being faster, this keeps the agent from reporting its own traffic: every new
        connection would be an event, which would need another connection to send.
        """
        headers = {**headers, "Content-Type": "application/json"}
        reused = self._connection is not None
        try:
            try:
                status, text = self._exchange(path, body, headers)
            except (http.client.HTTPException, OSError):
                self.close()
                if not reused:
                    raise
                # The server may simply have closed the idle connection.
                status, text = self._exchange(path, body, headers)
        except (http.client.HTTPException, OSError) as error:
            self.close()
            reason = str(error) or type(error).__name__
            raise TransportError(f"cannot reach {self._server_url}: {reason}") from error
        try:
            answer = json.loads(text)
        except ValueError:
            answer = None
        if status not in (200, 201) or not isinstance(answer, dict):
            detail = answer.get("detail") if isinstance(answer, dict) else None
            raise TransportError(f"server answered {status} to {path}: {str(detail)[:200]}")
        return answer

    def _exchange(self, path: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        if self._connection is None:
            kind = http.client.HTTPSConnection if self._secure else http.client.HTTPConnection
            self._connection = kind(*self._address, timeout=TIMEOUT_SECONDS)
        self._connection.request("POST", path, body, headers)
        response = self._connection.getresponse()
        return response.status, response.read(1024 * 1024)

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    # Enrollment

    def _host_key(self) -> str:
        """Return this host's signing key, enrolling first if there is none."""
        try:
            key = self._key_path.read_text("ascii").strip()
            if key:
                return key
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as error:
            raise TransportError(f"cannot read {self._key_path}: {error}") from error

        enroll_key = os.environ.get(ENROLL_KEY_VARIABLE)
        if not enroll_key:
            raise TransportError(f"not enrolled yet: set {ENROLL_KEY_VARIABLE}")
        body = json.dumps({"host_id": self._host_id, "agent_version": __version__}).encode()
        key = str(self._request("/enroll", body, {ENROLL_HEADER: enroll_key}).get("host_key", ""))
        if not key:
            raise TransportError("the server sent no host key")
        try:
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            # Readable only by this user where the system supports that mode.
            descriptor = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(descriptor, "w", encoding="ascii") as file:
                file.write(key)
        except (OSError, ValueError) as error:
            raise TransportError(f"cannot save {self._key_path}: {error}") from error
        log.info("enrolled with %s as %s", self._server_url, self._host_id)
        return key

    # Sending

    def _send_batch(self, key: str, lines: list[bytes]) -> None:
        body = b'{"events":[' + b",".join(lines) + b"]}"
        timestamp = str(int(time.time()))
        headers = {
            HOST_HEADER: self._host_id,
            TIME_HEADER: timestamp,
            SIGNATURE_HEADER: sign(key, self._host_id, timestamp, body),
        }
        answer = self._request("/ingest", body, headers)
        self._last_contact = time.monotonic()
        if answer.get("rejected"):
            log.warning("the server rejected %s events as invalid", answer["rejected"])

    def send_pending(self) -> None:
        """Send everything that is waiting, or a heartbeat if it has been quiet."""
        key = self._host_key()
        while True:
            lines, position = self._log.unsent(MAX_BATCH_EVENTS, MAX_BATCH_BYTES)
            if not lines:
                break
            self._send_batch(key, [line for line in lines if _is_json(line)])
            self._log.mark_sent(position)
        if time.monotonic() - self._last_contact >= HEARTBEAT_SECONDS:
            self._send_batch(key, [])

    def try_send(self) -> float:
        """Send, and return how many seconds to wait before the next attempt."""
        try:
            self.send_pending()
        except (TransportError, OSError) as error:
            self._failures += 1
            if self._failures == 1:  # do not fill the log during a long outage
                log.warning("%s. Events are kept and will be sent later", error)
            delay = min(MAX_RETRY_SECONDS, 2.0 ** min(self._failures, 10))
            # Spread retries, so that many agents do not all return at the same moment.
            return delay * random.uniform(0.5, 1)  # noqa: S311
        if self._failures:
            log.info("sending to %s works again", self._server_url)
            self._failures = 0
        return SEND_INTERVAL

    def run(self, stop: threading.Event) -> None:
        delay = 0.0
        while not stop.wait(delay):
            try:
                delay = self.try_send()
            except Exception:
                log.exception("sending failed")
                delay = MAX_RETRY_SECONDS


def _is_json(line: bytes) -> bool:
    """One damaged line would otherwise make the server refuse the batch forever."""
    try:
        json.loads(line)
    except ValueError:
        if line:
            log.warning("skipped a damaged line in the event log")
        return False
    return True
