"""The real agent program sending to a real server program.

Set SENTINEL_TEST_SERVER to test a server that is already running, such as the Docker one.
SENTINEL_ENROLL_KEY and SENTINEL_ADMIN_KEY must then hold its keys.
"""

import os
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
from conftest import ADMIN_KEY, ENROLL_KEY

from common.signing import ADMIN_HEADER

ROOT = Path(__file__).parent.parent


def wait_until(check, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except httpx.TransportError:
            pass
        time.sleep(0.2)
    raise AssertionError("timed out")


@pytest.fixture
def server(tmp_path):
    """Yields the server's address and both keys."""
    if url := os.environ.get("SENTINEL_TEST_SERVER"):
        yield url, os.environ["SENTINEL_ENROLL_KEY"], os.environ["SENTINEL_ADMIN_KEY"]
        return
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    env_file = tmp_path / "server.env"
    env_file.write_text(
        f"SENTINEL_ENROLL_KEY={ENROLL_KEY}\n"
        f"SENTINEL_ADMIN_KEY={ADMIN_KEY}\n"
        "SENTINEL_BIND=127.0.0.1\n"
        f"SENTINEL_DATABASE_URL=sqlite:///{(tmp_path / 'test.db').as_posix()}\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-m", "server.main", "--env-file", str(env_file), "--port", str(port)],
        cwd=ROOT,
        env={k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")},
    )
    try:
        yield f"http://127.0.0.1:{port}", ENROLL_KEY, ADMIN_KEY
    finally:
        process.terminate()
        process.wait()


def test_agent_event_reaches_server_and_raises_alert(server, tmp_path):
    url, enroll_key, admin_key = server
    wait_until(lambda: httpx.get(f"{url}/health").status_code == 200)

    host_id = f"test-{uuid.uuid4().hex[:12]}"
    watched = tmp_path / "watched"
    watched.mkdir()
    config = tmp_path / "agent.toml"
    config.write_text(
        f"host_id = '{host_id}'\n"
        f"server_url = '{url}'\n"
        f"log_path = '{tmp_path / 'events.jsonl'}'\n"
        f"host_key_path = '{tmp_path / 'host.key'}'\n"
        f"watch_paths = ['{watched}']\n"
        f"quarantine_path = '{tmp_path / 'quarantine'}'\n"
        f"state_path = '{tmp_path / 'state'}'\n",
        encoding="utf-8",
    )
    agent = subprocess.Popen(
        [sys.executable, "-m", "agent.main", "--config", str(config), "--duration", "60"],
        cwd=ROOT,
        env={**os.environ, "SENTINEL_ENROLL_KEY": enroll_key},
    )
    try:
        assert "app.js" in httpx.get(f"{url}/dashboard/").text
        with httpx.Client(base_url=url, headers={ADMIN_HEADER: admin_key}) as api:
            wait_until(lambda: host_id in [h["host_id"] for h in api.get("/hosts").json()])
            time.sleep(1)
            (watched / "report.pdf").write_bytes(b"MZ harmless")  # looks like a program
            query = {"host_id": host_id, "event_type": "file"}
            [event] = wait_until(lambda: api.get("/events", params=query).json())
            alerts = api.get("/alerts", params={"host_id": host_id, "rule_id": "SL-008"}).json()
            # SL-008 asks for quarantine by itself. The agent is in dry run, so it only reports.
            done = lambda: [  # noqa: E731
                a
                for a in api.get("/actions", params={"host_id": host_id}).json()
                if a["status"] == "dry_run"
            ]
            [action] = wait_until(done)
    finally:
        agent.terminate()
        agent.wait()
    assert event["data"]["path"].endswith("report.pdf")
    assert len(event["data"]["sha256"]) == 64
    assert len(alerts) == 1
    assert action["action"] == "quarantine_file"
    assert (watched / "report.pdf").exists()
