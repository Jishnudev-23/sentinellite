"""Tests for response commands, the evidence log, key rotation, rate limits and integrity."""

import json
import time

import pytest
from conftest import ADMIN_KEY, ENROLL_KEY, make_event
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DatabaseError
from test_server import enroll, post

from common.integrity import code_hash
from common.signing import (
    HOST_HEADER,
    SIGNATURE_HEADER,
    TIME_HEADER,
    sign,
    verify_reply,
)
from server.config import Settings
from server.db import open_database
from server.main import create_app
from server.ratelimit import RateLimiter

DISGUISED = {"path": "C:\\Users\\lab\\Downloads\\report.pdf", "sha256": "a" * 64, "size": 11}
CURRENT = code_hash()


@pytest.fixture
def host_key(client):
    return enroll(client).json()["host_key"]


def signed(client, key, path, payload, host_id="lab"):
    body = b"" if payload is None else json.dumps(payload).encode()
    timestamp = str(int(time.time()))
    signature = sign(key, host_id, timestamp, body)
    headers = {HOST_HEADER: host_id, TIME_HEADER: timestamp, SIGNATURE_HEADER: signature}
    response = client.post(path, content=body, headers=headers)
    return response, signature


def sync(client, key, results=(), mode="dry_run", agent_hash=CURRENT, isolated=False):
    status = {"response_mode": mode, "isolated": isolated, "agent_hash": agent_hash}
    response, signature = signed(
        client, key, "/commands", {"status": status, "results": list(results)}
    )
    assert response.status_code == 200, response.text
    assert verify_reply(key, "lab", signature, response.content, response.headers[SIGNATURE_HEADER])
    return response.json()["commands"]


def alert_for(client, admin, key, **data):
    post(client, key, [make_event(**{**DISGUISED, **data})])
    return admin.get("/alerts").json()[0]


# Commands


def test_matching_rule_requests_its_response_by_itself(client, admin, host_key):
    alert = alert_for(client, admin, host_key)
    assert alert["rule_id"] == "SL-008"
    commands = sync(client, host_key)
    assert commands == [
        {
            "id": 1,
            "action": "quarantine_file",
            "arguments": {"path": DISGUISED["path"], "sha256": "a" * 64},
        }
    ]
    assert sync(client, host_key) == []  # handed out once
    listed = admin.get(f"/actions?alert_id={alert['id']}").json()
    assert listed[0]["status"] == "sent"
    assert listed[0]["requested_by"] == "rule SL-008"


def test_automatic_responses_can_be_turned_off(tmp_path):
    url = f"sqlite:///{(tmp_path / 'off.db').as_posix()}"
    settings = Settings(
        enroll_key=ENROLL_KEY, admin_key=ADMIN_KEY, database_url=url, auto_response=False
    )
    app = create_app(settings)
    client = TestClient(app)
    key = enroll(client).json()["host_key"]
    post(client, key, [make_event(**DISGUISED)])
    assert sync(client, key) == []
    app.state.engine.dispose()


def test_result_is_stored_and_quarantine_enters_the_evidence_log(client, admin, host_key):
    alert_for(client, admin, host_key)
    command = sync(client, host_key)[0]
    result = {
        "id": command["id"],
        "status": "done",
        "detail": "Moved.",
        "sha256": "a" * 64,
        "size": 11,
        "stored_as": "1.bin",
    }
    sync(client, host_key, [result], mode="enabled")
    action = admin.get("/actions").json()[0]
    assert (action["status"], action["detail"]) == ("done", "Moved.")
    kinds = [entry["kind"] for entry in admin.get("/evidence").json()]
    assert kinds == ["quarantined", "flagged"]
    assert admin.get("/evidence/verify").json()["valid"] is True


def test_a_restored_file_is_not_quarantined_again_by_itself(client, admin, host_key):
    alert_for(client, admin, host_key)
    quarantine = sync(client, host_key)[0]
    moved = {"id": quarantine["id"], "status": "done", "detail": "", "sha256": "a" * 64, "size": 11}
    sync(client, host_key, [moved])
    admin.post("/actions", json={"action": "restore_file", "item": quarantine["id"]})
    restore = sync(client, host_key)[0]
    sync(
        client,
        host_key,
        [{"id": restore["id"], "status": "done", "detail": "", "sha256": "a" * 64}],
    )
    alert_for(client, admin, host_key)  # the restored file shows up again
    assert sync(client, host_key) == []
    assert len(admin.get("/alerts").json()) == 2  # still alerted
    alert_for(client, admin, host_key, sha256="b" * 64)  # changed since: quarantined again
    assert [c["action"] for c in sync(client, host_key)] == ["quarantine_file"]


def test_a_result_is_accepted_once_and_only_from_its_host(client, admin, host_key):
    other = enroll(client, "other").json()["host_key"]
    alert_for(client, admin, host_key)
    command = sync(client, host_key)[0]
    done = {"id": command["id"], "status": "done", "detail": "x"}
    status = {"response_mode": "enabled", "isolated": False, "agent_hash": None}
    signed(client, other, "/commands", {"status": status, "results": [done]}, "other")
    assert admin.get("/actions").json()[0]["status"] == "sent"
    sync(client, host_key, [{**done, "status": "failed"}])
    sync(client, host_key, [done])
    assert admin.get("/actions").json()[0]["status"] == "failed"


def test_people_can_request_actions_built_from_the_alert(client, admin, host_key):
    post(client, host_key, [make_event(path="C:\\x.txt")])  # no alert
    alert = alert_for(client, admin, host_key)
    sync(client, host_key)
    made = admin.post("/actions", json={"action": "quarantine_file", "alert_id": alert["id"]})
    assert made.status_code == 201
    assert made.json()["arguments"]["path"] == DISGUISED["path"]
    isolate = admin.post("/actions", json={"action": "isolate_host", "host_id": "lab"})
    assert isolate.status_code == 201
    assert [c["action"] for c in sync(client, host_key)] == ["quarantine_file", "isolate_host"]


@pytest.mark.parametrize(
    "wanted,code",
    [
        ({"action": "kill_process", "alert_id": 1}, 422),  # a file alert names no process
        ({"action": "quarantine_file", "alert_id": 999}, 404),
        ({"action": "isolate_host", "host_id": "nobody"}, 404),
        ({"action": "restore_file", "item": 1}, 422),  # not quarantined yet
        ({"action": "format_disk", "host_id": "lab"}, 422),
        ({"action": "isolate_host", "host_id": "lab", "extra": 1}, 422),
    ],
)
def test_impossible_actions_are_refused(client, admin, host_key, wanted, code):
    alert_for(client, admin, host_key)
    assert admin.post("/actions", json=wanted).status_code == code


def test_actions_and_evidence_need_the_admin_key(client):
    for path in ("/actions", "/evidence", "/evidence/verify"):
        assert client.get(path).status_code == 401
    assert (
        client.post("/actions", json={"action": "isolate_host", "host_id": "lab"}).status_code
        == 401
    )


def test_commands_need_a_valid_signature(client, host_key):
    response, _ = signed(client, "0" * 64, "/commands", {"status": {}, "results": []})
    assert response.status_code == 401
    bad, _ = signed(client, host_key, "/commands", {"status": {"response_mode": "yes"}})
    assert bad.status_code == 422


def test_host_status_is_shown(client, admin, host_key):
    sync(client, host_key, mode="enabled", isolated=True)
    host = admin.get("/hosts").json()[0]
    assert (host["response_mode"], host["isolated"], host["integrity"]) == (
        "enabled",
        True,
        "verified",
    )
    sync(client, host_key, agent_hash="b" * 64)
    assert admin.get("/hosts").json()[0]["integrity"] == "differs"
    sync(client, host_key, agent_hash=None)
    assert admin.get("/hosts").json()[0]["integrity"] == "unknown"


def test_other_agent_versions_can_be_allowed(tmp_path):
    url = f"sqlite:///{(tmp_path / 'v.db').as_posix()}"
    settings = Settings(
        enroll_key=ENROLL_KEY,
        admin_key=ADMIN_KEY,
        database_url=url,
        agent_hashes=" " + "B" * 64 + " , ",  # spaces, capitals and empty items are fine
    )
    app = create_app(settings)
    assert "b" * 64 in app.state.agent_hashes
    assert CURRENT in app.state.agent_hashes
    app.state.engine.dispose()


# Evidence


def test_evidence_records_flagged_files_with_hash_and_host(client, admin, host_key):
    alert = alert_for(client, admin, host_key)
    entry = admin.get("/evidence").json()[0]
    assert entry["kind"] == "flagged"
    assert (entry["host_id"], entry["path"], entry["sha256"]) == (
        "lab",
        DISGUISED["path"],
        "a" * 64,
    )
    assert entry["alert_id"] == alert["id"]
    assert entry["previous_hash"] == "0" * 64


def test_evidence_cannot_be_changed_or_removed(app, client, admin, host_key):
    alert_for(client, admin, host_key)
    with app.state.engine.connect() as connection:
        for statement in ("UPDATE evidence SET path = 'x'", "DELETE FROM evidence"):
            with pytest.raises(DatabaseError, match="append-only"):
                connection.execute(text(statement))


def test_tampering_breaks_the_chain(app, client, admin, host_key):
    alert_for(client, admin, host_key)
    alert_for(client, admin, host_key, path="C:\\Users\\lab\\b.pdf")
    with app.state.engine.begin() as connection:  # someone with the database file
        connection.execute(text("DROP TRIGGER evidence_no_UPDATE"))
        connection.execute(text("UPDATE evidence SET sha256 = :h WHERE id = 1"), {"h": "c" * 64})
    result = admin.get("/evidence/verify").json()
    assert (result["valid"], result["first_bad_id"]) == (False, 1)


# Key rotation


def test_key_rotation_keeps_the_old_key_until_the_new_one_is_used(client, admin, host_key):
    response, signature = signed(client, host_key, "/rotate-key", None)
    assert response.status_code == 200
    assert verify_reply(
        host_key, "lab", signature, response.content, response.headers[SIGNATURE_HEADER]
    )
    new = response.json()["host_key"]
    assert new != host_key
    assert post(client, host_key, []).status_code == 200  # the agent may not have saved it yet
    assert post(client, new, []).status_code == 200
    assert post(client, host_key, []).status_code == 401  # replaced now


def test_people_can_ask_a_host_to_rotate(client, admin, host_key):
    admin.post("/actions", json={"action": "rotate_key", "host_id": "lab"})
    assert sync(client, host_key)[0]["action"] == "rotate_key"


def test_revoking_also_drops_the_next_key(client, admin, host_key):
    new = signed(client, host_key, "/rotate-key", None)[0].json()["host_key"]
    admin.delete("/hosts/lab/key")
    assert post(client, new, []).status_code == 401


# Rate limits


def test_rate_limiter_allows_a_burst_then_the_steady_rate():
    now = [0.0]
    limiter = RateLimiter(per_second=1, burst=3, clock=lambda: now[0])
    assert [limiter.wait_needed("a") for _ in range(3)] == [0, 0, 0]
    assert limiter.wait_needed("a") == pytest.approx(1)
    assert limiter.wait_needed("b") == 0  # callers are counted apart
    now[0] += 1
    assert limiter.wait_needed("a") == 0


def test_rate_limiter_forgets_idle_callers(monkeypatch):
    from server import ratelimit

    monkeypatch.setattr(ratelimit, "MAX_CALLERS", 10)
    now = [0.0]
    limiter = RateLimiter(per_second=1, burst=1, clock=lambda: now[0])
    for number in range(11):
        limiter.wait_needed(str(number))
    now[0] += 5
    limiter.wait_needed("new")
    assert len(limiter._buckets) <= 2


def test_guessing_the_admin_key_is_slowed_down(client):
    answers = [client.post("/login", json={"key": "wrong" * 8}).status_code for _ in range(6)]
    assert answers[:5] == [401] * 5
    assert answers[5] == 429
    response = client.post("/login", json={"key": ADMIN_KEY})
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


def test_flooding_agent_routes_is_limited_per_host(app, client, host_key):
    app.state.limiters["agent"] = RateLimiter(per_second=0.01, burst=2)
    assert [post(client, host_key, []).status_code for _ in range(3)] == [200, 200, 429]
    other = enroll(client, "other").json()["host_key"]
    assert post(client, other, [], host_id="other").status_code == 200


# Database upgrades


def test_older_database_gets_the_new_columns_and_keeps_its_data(tmp_path):
    path = tmp_path / "old.db"
    old = create_engine(f"sqlite:///{path.as_posix()}")
    with old.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE hosts (host_id VARCHAR(128) PRIMARY KEY, key VARCHAR(64), "
                "agent_version VARCHAR(32), enrolled_at DATETIME, last_seen DATETIME)"
            )
        )
        connection.execute(
            text("INSERT INTO hosts VALUES ('old', NULL, '0.1.0', '2026-01-01', '2026-01-01')")
        )
    old.dispose()
    engine = open_database(f"sqlite:///{path.as_posix()}")
    with engine.connect() as connection:
        row = connection.execute(text("SELECT host_id, next_key, isolated FROM hosts")).one()
    assert tuple(row) == ("old", None, None)
    engine.dispose()
