"""Server tests: enrollment, signatures, ingest and reading back."""

import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import ADMIN_KEY, ENROLL_KEY, make_event

from common.signing import (
    ADMIN_HEADER,
    ENROLL_HEADER,
    HOST_HEADER,
    SIGNATURE_HEADER,
    TIME_HEADER,
    sign,
)
from server.api import deps
from server.config import load_settings, read_env_file
from server.db import open_database
from server.main import main


def enroll(client, host_id="lab", key=ENROLL_KEY):
    body = {"host_id": host_id, "agent_version": "0.1.0"}
    return client.post("/enroll", json=body, headers={ENROLL_HEADER: key})


@pytest.fixture
def host_key(client):
    return enroll(client).json()["host_key"]


def post(client, key, events, host_id="lab", when=None, body=None):
    if body is None:
        items = [e if isinstance(e, dict) else json.loads(e.model_dump_json()) for e in events]
        body = json.dumps({"events": items}).encode()
    timestamp = str(int(time.time())) if when is None else when
    headers = {
        HOST_HEADER: host_id,
        TIME_HEADER: timestamp,
        SIGNATURE_HEADER: sign(key, host_id, timestamp, body),
    }
    return client.post("/ingest", content=body, headers=headers)


def counts(accepted=0, duplicates=0, rejected=0):
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}


# Enrollment


def test_enrolling_needs_the_enrollment_key(client):
    assert enroll(client, key="wrong").status_code == 401
    assert enroll(client, key="").status_code == 401
    assert client.post("/enroll", json={}).status_code == 401


def test_each_host_gets_its_own_key(client):
    first, second = enroll(client, "a"), enroll(client, "b")
    assert first.status_code == second.status_code == 201
    assert first.json()["host_key"] != second.json()["host_key"]


def test_enrolled_host_cannot_be_taken_over(client, host_key):
    assert enroll(client).status_code == 409
    assert post(client, host_key, []).status_code == 200


def test_revoked_host_must_enroll_again(client, admin, host_key):
    post(client, host_key, [make_event()])
    assert admin.delete("/hosts/lab/key").status_code == 204
    assert post(client, host_key, []).status_code == 401
    new_key = enroll(client).json()["host_key"]
    assert new_key != host_key
    assert post(client, host_key, []).status_code == 401
    assert post(client, new_key, []).status_code == 200
    assert len(admin.get("/events").json()) == 1  # the old events are kept


def test_bad_host_name_is_refused(client):
    assert enroll(client, "bad host").status_code == 422


# Signatures


def test_unsigned_or_wrongly_signed_payloads_are_refused(client, admin, host_key):
    assert client.post("/ingest", json={"events": []}).status_code == 401
    assert post(client, "0" * 64, [make_event()]).status_code == 401
    assert post(client, host_key, [make_event()], host_id="stranger").status_code == 401
    assert admin.get("/events").json() == []


def test_changed_payload_is_refused(client, host_key):
    timestamp = str(int(time.time()))
    headers = {
        HOST_HEADER: "lab",
        TIME_HEADER: timestamp,
        SIGNATURE_HEADER: sign(host_key, "lab", timestamp, b'{"events":[]}'),
    }
    assert client.post("/ingest", content=b'{"events":[] }', headers=headers).status_code == 401
    later = {**headers, TIME_HEADER: str(int(timestamp) + 1)}
    assert client.post("/ingest", content=b'{"events":[]}', headers=later).status_code == 401


@pytest.mark.parametrize("offset", [-301, 302])
def test_old_and_future_payloads_are_refused(client, host_key, offset):
    answer = post(client, host_key, [], when=str(int(time.time()) + offset))
    assert answer.status_code == 401
    assert "clock" in answer.json()["detail"]


@pytest.mark.parametrize("when", ["", "soon", "-5", "1.5"])
def test_bad_timestamp_is_refused(client, host_key, when):
    assert post(client, host_key, [], when=when).status_code == 401


# Ingest


def test_events_are_stored_and_read_back_unchanged(client, admin, host_key):
    event = make_event(path="C:\\päth <script>.exe")
    assert post(client, host_key, [event]).json() == counts(accepted=1)
    [stored] = admin.get("/events").json()
    for name, value in json.loads(event.model_dump_json()).items():
        assert stored[name] == value


def test_repeated_events_are_stored_once(client, admin, host_key):
    event = make_event()
    assert post(client, host_key, [event, event]).json() == counts(accepted=1, duplicates=1)
    assert post(client, host_key, [event]).json() == counts(duplicates=1)
    assert len(admin.get("/events").json()) == 1


def test_invalid_events_do_not_block_valid_ones(client, host_key):
    batch = [{"nonsense": 1}, make_event()]
    assert post(client, host_key, batch).json() == counts(accepted=1, rejected=1)


def test_host_cannot_report_events_for_another(client, admin, host_key):
    assert post(client, host_key, [make_event("other")]).json() == counts(rejected=1)
    assert admin.get("/events").json() == []


def test_two_hosts_may_use_the_same_event_id(client, host_key):
    event = json.loads(make_event().model_dump_json())
    other_key = enroll(client, "other").json()["host_key"]
    assert post(client, host_key, [event]).json() == counts(accepted=1)
    copy = {**event, "host_id": "other"}
    assert post(client, other_key, [copy], host_id="other").json() == counts(accepted=1)


@pytest.mark.parametrize(
    "body", [b"", b"[]", b"{}", b'{"events": {}}', b"\xff", b"[" * 100_000, b'{"events": null}']
)
def test_malformed_payloads_are_refused(client, host_key, body):
    assert post(client, host_key, [], body=body).status_code == 422


def test_oversized_payloads_are_refused(client, host_key, monkeypatch):
    too_many = b'{"events": [' + b",".join([b"1"] * 501) + b"]}"
    assert post(client, host_key, [], body=too_many).status_code == 422
    monkeypatch.setattr(deps, "MAX_BODY_BYTES", 10)
    assert post(client, host_key, [make_event()]).status_code == 413


# Reading


@pytest.mark.parametrize(
    ("method", "path"), [("GET", "/hosts"), ("GET", "/events"), ("DELETE", "/hosts/lab/key")]
)
def test_reading_needs_the_admin_key(client, host_key, method, path):
    assert client.request(method, path).status_code == 401
    wrong = {ADMIN_HEADER: ENROLL_KEY}
    assert client.request(method, path, headers=wrong).status_code == 401


def test_hosts_show_last_seen_but_never_the_key(client, admin, host_key):
    [before] = admin.get("/hosts").json()
    time.sleep(0.02)
    post(client, host_key, [])  # a heartbeat
    [after] = admin.get("/hosts").json()
    assert after["last_seen"] > before["last_seen"]
    assert after["last_seen"].endswith("Z")
    assert host_key not in json.dumps(after)


def test_events_can_be_filtered_and_paged(client, admin, host_key):
    post(client, host_key, [make_event(size=n) for n in range(5)])
    page = admin.get("/events", params={"limit": 2}).json()
    assert [e["data"]["size"] for e in page] == [4, 3]
    page = admin.get("/events", params={"limit": 2, "before_id": page[-1]["id"]}).json()
    assert [e["data"]["size"] for e in page] == [2, 1]
    assert admin.get("/events", params={"host_id": "other"}).json() == []
    assert admin.get("/events", params={"event_type": "process"}).json() == []
    assert admin.get("/events", params={"event_type": "nonsense"}).status_code == 422
    assert admin.get("/events", params={"limit": 0}).status_code == 422


def test_revoking_an_unknown_host_is_not_found(admin):
    assert admin.delete("/hosts/nobody/key").status_code == 404


# Settings


@pytest.fixture
def env_file(tmp_path):
    """An empty settings file, so that tests never read the real .env."""
    path = tmp_path / "test.env"
    path.touch()
    return path


def test_env_file_is_read_like_compose_does(env_file):
    env_file.write_text(
        "# SENTINEL_BIND=1.1.1.1\n\nSENTINEL_BIND = 192.168.56.1\n"
        "SENTINEL_ENROLL_KEY='a=b$c'\nSENTINEL_ADMIN_KEY=\"x\"\nSENTINEL_AGENT_HASHES=\nnonsense\n",
        encoding="utf-8-sig",
    )
    assert read_env_file(env_file) == {
        "SENTINEL_BIND": "192.168.56.1",
        "SENTINEL_ENROLL_KEY": "a=b$c",
        "SENTINEL_ADMIN_KEY": "x",
        "SENTINEL_AGENT_HASHES": "",
    }


@pytest.mark.parametrize(
    ("variable", "arguments", "address"),
    [
        (None, [], "192.168.56.1"),
        ("10.0.0.1", [], "10.0.0.1"),
        ("10.0.0.1", ["--host", "127.0.0.1"], "127.0.0.1"),  # --host wins
    ],
)
def test_server_starts_from_the_env_file(monkeypatch, env_file, variable, arguments, address):
    for name in ("ENROLL_KEY", "ADMIN_KEY", "BIND", "DATABASE_URL"):
        monkeypatch.delenv(f"SENTINEL_{name}", raising=False)
    if variable:
        monkeypatch.setenv("SENTINEL_BIND", variable)
    env_file.write_text(
        f"SENTINEL_ENROLL_KEY={ENROLL_KEY}\nSENTINEL_ADMIN_KEY={ADMIN_KEY}\n"
        "SENTINEL_BIND=192.168.56.1\n"
        f"SENTINEL_DATABASE_URL=sqlite:///{env_file.with_name('test.db').as_posix()}\n"
    )
    started = {}
    monkeypatch.setattr("server.main.uvicorn.run", lambda app, **options: started.update(options))
    assert main(["--env-file", str(env_file), *arguments]) == 0
    assert started["host"] == address


def test_missing_env_file_is_explained(tmp_path, caplog):
    assert main(["--env-file", str(tmp_path / "missing.env")]) == 2
    assert "cannot read" in caplog.text


def test_server_refuses_to_start_without_strong_keys(monkeypatch, caplog, env_file):
    monkeypatch.delenv("SENTINEL_ENROLL_KEY", raising=False)
    monkeypatch.setenv("SENTINEL_ADMIN_KEY", "hunter2")
    assert main(["--env-file", str(env_file)]) == 2
    assert "SENTINEL_ENROLL_KEY" in caplog.text
    assert "SENTINEL_ADMIN_KEY" in caplog.text
    assert "hunter2" not in caplog.text


def test_settings_do_not_show_the_keys():
    settings = load_settings({"SENTINEL_ENROLL_KEY": ENROLL_KEY, "SENTINEL_ADMIN_KEY": ADMIN_KEY})
    assert settings.enroll_key == ENROLL_KEY
    assert ENROLL_KEY not in repr(settings)
    assert ADMIN_KEY not in repr(settings)


# Alerts


def test_matching_event_raises_an_alert_linked_to_it(client, admin, host_key):
    event = make_event(path="C:\\Users\\a\\Downloads\\a.exe")
    answer = post(client, host_key, [make_event(), event])
    assert answer.json() == counts(accepted=2)  # nothing that reveals the alert
    [alert] = admin.get("/alerts").json()
    assert (alert["rule_id"], alert["severity"], alert["host_id"]) == ("SL-007", "low", "lab")
    assert alert["techniques"] == ["T1105"]
    assert alert["event"]["event_id"] == str(event.event_id)


def test_repeated_event_raises_one_alert(client, admin, host_key):
    event = make_event(path="C:\\Users\\a\\Downloads\\a.exe")
    post(client, host_key, [event, event])
    post(client, host_key, [event])
    assert len(admin.get("/alerts").json()) == 1


def test_alerts_can_be_filtered_and_paged(client, admin, host_key):
    paths = ["C:\\Users\\a\\Downloads\\a.exe", "C:\\Users\\a\\Downloads\\b.pdf"]
    post(client, host_key, [make_event(path=p, sha256="a" * 64) for p in paths])

    def rules(**params):
        return [a["rule_id"] for a in admin.get("/alerts", params=params).json()]

    assert rules() == ["SL-008", "SL-007"]
    assert rules(severity="high") == ["SL-008"]
    assert rules(rule_id="SL-007") == ["SL-007"]
    assert rules(host_id="other") == []
    newest = admin.get("/alerts").json()[0]["id"]
    assert rules(before_id=newest) == ["SL-007"]
    assert admin.get("/alerts", params={"severity": "huge"}).status_code == 422


def test_rules_are_listed(admin):
    rules = admin.get("/rules").json()
    assert len(rules) == 20
    assert rules[0]["id"] == "SL-001"


@pytest.mark.parametrize("path", ["/alerts", "/rules"])
def test_alerts_and_rules_need_the_admin_key(client, path):
    assert client.get(path).status_code == 401


def test_server_refuses_to_start_with_a_broken_rule(monkeypatch, caplog, tmp_path, env_file):
    (tmp_path / "bad.yaml").write_text("id: 1")
    monkeypatch.setenv("SENTINEL_ENROLL_KEY", ENROLL_KEY)
    monkeypatch.setenv("SENTINEL_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", "sqlite://")
    monkeypatch.setenv("SENTINEL_RULES_DIR", str(tmp_path))
    assert main(["--env-file", str(env_file)]) == 2
    assert "bad.yaml" in caplog.text


def test_many_requests_at_once_do_not_disturb_each_other(client, admin, host_key):
    path = "C:\\Users\\a\\Downloads\\a{}.exe"
    post(client, host_key, [make_event(path=path.format("first"))])

    def work(number):
        if number % 5 == 0:
            return post(client, host_key, [make_event(path=path.format(number))]).status_code
        return admin.get("/alerts/1/tree" if number % 2 else "/alerts/1").status_code

    with ThreadPoolExecutor(16) as pool:
        assert set(pool.map(work, range(200))) == {200}
    assert len(admin.get("/alerts?limit=500").json()) == 41


def test_in_memory_database_is_refused():
    with pytest.raises(ValueError, match="in-memory"):
        open_database("sqlite://")
