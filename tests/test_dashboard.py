"""Tests for the dashboard's login, live feed, process tree, techniques and files."""

import asyncio
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import ADMIN_KEY
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect
from test_rules import data_for
from test_server import enroll, host_key, post  # noqa: F401 - host_key is a fixture

from common.schema import new_event
from server.engine.attack import TACTICS, TECHNIQUES
from server.engine.tree import Start, build_tree
from server.live import MAX_WAITING, Broadcaster
from server.models import Alert
from server.sessions import COOKIE, LIFETIME_SECONDS, Sessions

DASHBOARD = Path(__file__).parent.parent / "dashboard"
START = datetime(2026, 1, 15, tzinfo=UTC)
ORIGIN = {"origin": "http://testserver"}


@pytest.fixture
def browser(app):
    """A client that has logged in and holds the cookie."""
    browser = TestClient(app)
    assert browser.post("/login", json={"key": ADMIN_KEY}).status_code == 204
    return browser


def dropped(name="a.exe"):
    path = f"C:\\Users\\a\\Downloads\\{name}"
    return new_event("file", "lab", "0.2.0", data_for("file", action="create", path=path))


def started(pid, ppid, name, parent_name, **data):
    values = {"pid": pid, "ppid": ppid, "name": name, "parent_name": parent_name, **data}
    return new_event("process", "lab", "0.2.0", data_for("process", **values))


# Login


def test_login_gives_a_protected_cookie_that_works(app):
    browser = TestClient(app)
    assert browser.get("/alerts").status_code == 401
    cookie = browser.post("/login", json={"key": ADMIN_KEY}).headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert ADMIN_KEY not in cookie
    assert browser.get("/alerts").status_code == 200


def test_wrong_key_and_made_up_cookie_are_refused(app):
    browser = TestClient(app)
    assert browser.post("/login", json={"key": "wrong"}).status_code == 401
    assert COOKIE not in browser.cookies
    assert TestClient(app, cookies={COOKIE: "made-up"}).get("/alerts").status_code == 401


def test_logging_out_ends_the_session_on_the_server(app, browser):
    token = browser.cookies[COOKIE]
    assert browser.post("/logout").status_code == 204
    assert TestClient(app, cookies={COOKIE: token}).get("/alerts").status_code == 401


def test_sessions_expire():
    now = [0.0]
    sessions = Sessions(clock=lambda: now[0])
    token = sessions.create()
    now[0] = LIFETIME_SECONDS - 1
    assert sessions.is_valid(token)
    now[0] = LIFETIME_SECONDS
    assert not sessions.is_valid(token)


# Live feed


def test_new_alert_is_sent_to_the_open_dashboard(client, browser, host_key):  # noqa: F811
    with browser.websocket_connect("/live", headers=ORIGIN) as socket:
        assert socket.receive_json() == {"type": "ready"}
        post(client, host_key, [dropped()])
        message = socket.receive_json()
    assert message["type"] == "alert"
    assert message["alert"] == browser.get("/alerts").json()[0]


@pytest.mark.parametrize("headers", [{}, {"origin": "http://evil.test"}, {"origin": "null"}])
def test_other_websites_cannot_listen(browser, headers):
    with pytest.raises(WebSocketDisconnect), browser.websocket_connect("/live", headers=headers):
        pass


def test_live_feed_needs_a_login(client):
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/live", headers=ORIGIN):
        pass


def test_dashboard_that_cannot_keep_up_is_marked_and_does_not_block():
    async def scenario():
        broadcaster = Broadcaster()
        subscriber = broadcaster.subscribe()
        for number in range(MAX_WAITING + 1):
            broadcaster.publish({"n": number})
        await asyncio.sleep(0)
        assert subscriber.lagging
        broadcaster.unsubscribe(subscriber)
        broadcaster.publish({"n": -1})
        await asyncio.sleep(0)
        assert subscriber.queue.qsize() == MAX_WAITING

    asyncio.run(scenario())


# Hosts


def test_host_goes_offline_when_silent_or_revoked(client, browser, host_key, monkeypatch):  # noqa: F811
    assert browser.get("/hosts").json()[0]["online"] is True
    monkeypatch.setattr("server.api.admin.ONLINE_FOR", timedelta(0))
    assert browser.get("/hosts").json()[0]["online"] is False
    monkeypatch.undo()
    browser.delete("/hosts/lab/key", headers={"X-Dashboard": "1"})
    assert browser.get("/hosts").json()[0]["online"] is False


def test_changes_from_a_browser_need_the_dashboard_header(client, browser, host_key):  # noqa: F811
    wanted = {"action": "isolate_host", "host_id": "lab"}
    refused = browser.post("/actions", json=wanted)
    assert refused.status_code == 403  # what another website could make the browser send
    assert browser.get("/actions").json() == []
    assert browser.post("/actions", json=wanted, headers={"X-Dashboard": "1"}).status_code == 201


# Process tree


def names(node):
    return [node["name"], [names(child) for child in node["children"]]]


def history(*rows):
    """Process starts one second apart, from (pid, ppid, name, parent_name)."""
    return [
        Start(
            index,
            START + timedelta(seconds=index),
            data_for("process", pid=pid, ppid=ppid, name=name, parent_name=parent),
        )
        for index, (pid, ppid, name, parent) in enumerate(rows)
    ]


def tree_for(starts, index):
    start = starts[index]
    return build_tree(starts, start.id, "process", start.when, start.data)


def test_tree_shows_ancestors_and_descendants_but_not_siblings():
    starts = history(
        (10, 1, "winword.exe", "explorer.exe"),
        (11, 10, "splwow64.exe", "winword.exe"),
        (20, 10, "cmd.exe", "winword.exe"),
        (30, 20, "ping.exe", "cmd.exe"),
    )
    tree = tree_for(starts, 2)
    assert names(tree) == ["explorer.exe", [["winword.exe", [["cmd.exe", [["ping.exe", []]]]]]]]
    assert tree["started"] is None  # it was running before the agent
    assert tree["children"][0]["children"][0]["focus"] is True


def test_tree_is_not_confused_by_reused_pids():
    starts = history(
        (10, 1, "first.exe", None),
        (20, 10, "child-of-first.exe", "first.exe"),
        (10, 1, "second.exe", None),
        (30, 10, "child-of-second.exe", "second.exe"),
        (40, 10, "unrelated.exe", "other.exe"),
    )
    assert names(tree_for(starts, 0)) == ["first.exe", [["child-of-first.exe", []]]]
    assert names(tree_for(starts, 2)) == ["second.exe", [["child-of-second.exe", []]]]


def test_tree_survives_a_process_that_claims_to_be_its_own_parent():
    starts = history((10, 10, "a.exe", "a.exe"), (10, 10, "a.exe", "a.exe"))
    assert names(tree_for(starts, 1)) == ["a.exe", [["a.exe", [["a.exe", []]]]]]


def test_tree_size_is_limited():
    wide = history((1, 0, "top", None), *[(n, 1, "x", "top") for n in range(2, 1000)])
    assert len(tree_for(wide, 0)["children"]) == 199
    deep = history((1, 0, "top", None), *[(n, n - 1, "x", None) for n in range(2, 100)])
    tree_for(deep, 0)
    tree_for(deep, 98)


def test_tree_for_a_connection_finds_the_process_that_had_the_pid():
    starts = history((10, 1, "curl.exe", None), (10, 1, "later.exe", None))
    data = data_for("network", pid=10, process_name="curl.exe")
    assert build_tree(starts[:1], 99, "network", START, data)["name"] == "curl.exe"
    unknown = build_tree([], 99, "network", START, data)
    assert (unknown["name"], unknown["pid"], unknown["focus"]) == ("curl.exe", 10, True)
    assert build_tree(starts, 99, "network", START, {**data, "pid": None}) is None


def test_tree_of_a_stored_alert(client, browser, host_key):  # noqa: F811
    events = [
        started(100, 1, "WINWORD.EXE", "explorer.exe"),
        started(200, 100, "cmd.exe", "WINWORD.EXE"),
        started(300, 200, "ping.exe", "cmd.exe"),
        dropped(),
    ]
    post(client, host_key, events)
    by_rule = {a["rule_id"]: a["id"] for a in browser.get("/alerts").json()}
    tree = browser.get(f"/alerts/{by_rule['SL-001']}/tree").json()["tree"]
    assert names(tree) == ["explorer.exe", [["WINWORD.EXE", [["cmd.exe", [["ping.exe", []]]]]]]]
    assert browser.get(f"/alerts/{by_rule['SL-007']}/tree").json() == {"tree": None}


@pytest.mark.parametrize("path", ["/alerts/999", "/alerts/999/tree", f"/alerts/{2**70}"])
def test_unknown_alert_is_not_found(browser, path):
    assert browser.get(path).status_code == 404


# Techniques and counts


def test_every_technique_in_the_rules_has_a_name(browser):
    answer = browser.get("/techniques").json()
    assert {t["id"] for t in answer["techniques"]} == TECHNIQUES.keys()
    assert {t["tactic"] for t in answer["techniques"]} == set(TACTICS)


def test_alerts_are_counted(client, browser, host_key):  # noqa: F811
    post(client, host_key, [dropped("a.exe"), dropped("b.exe")])
    counts = {t["id"]: t["alerts"] for t in browser.get("/techniques").json()["techniques"]}
    assert (counts["T1105"], counts["T1047"]) == (2, 0)
    assert browser.get("/alerts-by-severity").json() == {"low": 2}
    assert browser.get("/alerts-by-severity?host_id=other").json() == {}


def test_recent_alerts_are_counted_apart(app, client, browser, host_key):  # noqa: F811
    post(client, host_key, [dropped("a.exe"), dropped("b.exe")])
    with Session(app.state.engine) as session:
        session.get(Alert, 1).created_at = datetime.now(UTC) - timedelta(hours=25)
        session.commit()
    assert browser.get("/alerts-by-severity?hours=24").json() == {"low": 1}
    assert browser.get("/alerts-by-severity").json() == {"low": 2}
    assert browser.get("/alerts-by-severity?hours=0").status_code == 422


@pytest.mark.parametrize(
    "path", ["/alerts/1", "/alerts/1/tree", "/techniques", "/alerts-by-severity"]
)
def test_dashboard_data_needs_a_login(client, path):
    assert client.get(path).status_code == 401


# Files


def test_dashboard_is_served_with_a_strict_content_policy(client):
    page = client.get("/")
    assert page.url.path == "/dashboard/"
    assert "SentinelLite" in page.text
    policy = page.headers["content-security-policy"]
    assert "script-src 'self'" in policy
    assert "unsafe" not in policy
    for name in ("app.js", "theme.js", "style.css", "icon.svg", "icons.svg"):
        assert client.get(f"/dashboard/{name}").status_code == 200


def test_page_never_treats_text_as_html():
    script = (DASHBOARD / "app.js").read_text("utf-8")
    banned = r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|\beval\b|srcdoc"
    assert re.findall(banned, script) == []
    page = (DASHBOARD / "index.html").read_text("utf-8")
    assert re.findall(r"<script>|\son\w+=|\sstyle=|https?://", page) == []
