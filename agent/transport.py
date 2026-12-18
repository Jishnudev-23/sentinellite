"""Enrolls with the server, sends it the event log in signed batches, fetches response
commands and rotates the host key."""

import http.client
import json
import logging
import os
import random
import re
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent import __version__
from agent.event_log import EventLog
from agent.response import Responder
from common.integrity import CodeWatch
from common.signing import (
    ENROLL_HEADER,
    HOST_HEADER,
    SIGNATURE_HEADER,
    TIME_HEADER,
    sign,
    verify_reply,
)

log = logging.getLogger(__name__)

ENROLL_KEY_VARIABLE = "SENTINEL_ENROLL_KEY"
MAX_BATCH_EVENTS = 500  # the server's limit
MAX_BATCH_BYTES = 1024 * 1024
SEND_INTERVAL = 2.0
HEARTBEAT_SECONDS = 30.0
MAX_RETRY_SECONDS = 60.0
TIMEOUT_SECONDS = 10.0
MAX_COMMAND_ROUNDS = 3
KEY_PATTERN = re.compile(r"[0-9a-f]{64}")


class TransportError(Exception):
    """The server could not be reached or refused the request."""


class Sender:
    """Sends events in order. An event counts as sent only once the server confirms it."""

    def __init__(
        self,
        server_url: str,
        host_id: str,
        key_path: Path,
        event_log: EventLog,
        responder: Responder | None = None,
        rotate_after_seconds: float | None = None,
    ) -> None:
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
        self._responder = responder
        self._code = CodeWatch() if responder else None
        self._results: list[dict[str, Any]] = []
        self._rotate_after = rotate_after_seconds

    # Connection

    def _request(
        self, path: str, body: bytes, headers: dict[str, str]
    ) -> tuple[dict[str, Any], bytes, str]:
        """POST over one lasting connection.

        Besides being faster, this keeps the agent from reporting its own traffic: every new
        connection would be an event, which would need another connection to send.
        """
        headers = {**headers, "Content-Type": "application/json"}
        reused = self._connection is not None
        try:
            try:
                status, text, reply_signature = self._exchange(path, body, headers)
            except (http.client.HTTPException, OSError):
                self.close()
                if not reused:
                    raise
                # The server may simply have closed the idle connection.
                status, text, reply_signature = self._exchange(path, body, headers)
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
        return answer, text, reply_signature

    def _exchange(self, path: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes, str]:
        if self._connection is None:
            kind = http.client.HTTPSConnection if self._secure else http.client.HTTPConnection
            self._connection = kind(*self._address, timeout=TIMEOUT_SECONDS)
        self._connection.request("POST", path, body, headers)
        response = self._connection.getresponse()
        text = response.read(1024 * 1024)
        return response.status, text, response.getheader(SIGNATURE_HEADER) or ""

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
        answer = self._request("/enroll", body, {ENROLL_HEADER: enroll_key})[0]
        key = self._save_key(answer.get("host_key"))
        log.info("enrolled with %s as %s", self._server_url, self._host_id)
        return key

    def _save_key(self, key: Any) -> str:
        if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
            raise TransportError("the server sent no valid host key")
        temporary = self._key_path.with_name(self._key_path.name + ".new")
        try:
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            temporary.unlink(missing_ok=True)
            # Readable only by this user where the system supports that mode.
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with open(descriptor, "w", encoding="ascii") as file:
                file.write(key)
            os.replace(temporary, self._key_path)  # never a half-written key
        except (OSError, ValueError) as error:
            raise TransportError(f"cannot save {self._key_path}: {error}") from error
        return key

    def _rotate_key(self, key: str) -> str:
        """Fetch and save a new key. The server accepts the old one until the new one is used."""
        answer = self._signed_request(key, "/rotate-key", b"", signed_reply=True)
        key = self._save_key(answer.get("host_key"))
        log.info("rotated the host key")
        return key

    def _key_is_old(self) -> bool:
        if not self._rotate_after:
            return False
        try:
            age = time.time() - self._key_path.stat().st_mtime
        except OSError:
            return False
        return age >= self._rotate_after

    # Sending

    def _signed_request(
        self, key: str, path: str, body: bytes, signed_reply: bool = False
    ) -> dict[str, Any]:
        timestamp = str(int(time.time()))
        signature = sign(key, self._host_id, timestamp, body)
        headers = {HOST_HEADER: self._host_id, TIME_HEADER: timestamp, SIGNATURE_HEADER: signature}
        answer, text, reply_signature = self._request(path, body, headers)
        if signed_reply and not verify_reply(key, self._host_id, signature, text, reply_signature):
            # Someone between agent and server may be trying to send commands of their own.
            raise TransportError(f"the answer to {path} was not signed with this host's key")
        self._last_contact = time.monotonic()
        return answer

    def _send_batch(self, key: str, lines: list[bytes]) -> None:
        body = b'{"events":[' + b",".join(lines) + b"]}"
        answer = self._signed_request(key, "/ingest", body)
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
        if self._responder:
            key = self._exchange_commands(key)  # also shows that the agent is alive
        elif time.monotonic() - self._last_contact >= HEARTBEAT_SECONDS:
            self._send_batch(key, [])
        if self._key_is_old():
            self._rotate_key(key)

    def _exchange_commands(self, key: str) -> str:
        """Report status and results, then carry out the commands that come back.

        Results go back straight away, so the dashboard shows them within seconds.
        """
        assert self._responder and self._code  # noqa: S101 - only called when both exist
        for _ in range(MAX_COMMAND_ROUNDS):
            status = {**self._responder.status(), "agent_hash": self._code.current()}
            body = json.dumps({"status": status, "results": self._results}).encode()
            answer = self._signed_request(key, "/commands", body, signed_reply=True)
            self._results = []  # only now that the server has them
            commands = answer.get("commands")
            if not isinstance(commands, list) or not commands:
                break
            for command in commands:
                if not isinstance(command, dict):
                    continue
                if command.get("action") == "rotate_key" and isinstance(command.get("id"), int):
                    key = self._rotate_key(key)
                    result = {
                        "id": command["id"],
                        "status": "done",
                        "detail": "Rotated the host key.",
                    }
                else:
                    result = self._responder.handle(command)
                if result:
                    self._results.append(result)
        return key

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
