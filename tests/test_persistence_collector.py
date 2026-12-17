"""Persistence collector tests using made-up autostart entries."""

import pytest

from agent.collectors.autostart import describe_task
from agent.collectors.persistence import PersistenceCollector
from common.schema import new_event

TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions>{}</Actions>
</Task>"""


@pytest.fixture
def entries():
    return {"HKLM\\Run\\Old": "old.exe"}


@pytest.fixture
def collector(entries):
    def read():
        if "fail" in entries:
            raise OSError("unreadable")
        return dict(entries)

    collector = PersistenceCollector({"run_key": read})
    assert collector.poll() == []  # existing entries are not reported
    return collector


def test_new_entry_is_reported_once(entries, collector):
    entries["HKLM\\Run\\New"] = "new.exe"
    [data] = collector.poll()
    assert data == {
        "mechanism": "run_key",
        "location": "HKLM\\Run\\New",
        "value": "new.exe",
        "process_name": None,
    }
    new_event("persistence", "lab", "0.1.0", data)
    assert collector.poll() == []


def test_changed_entry_is_reported(entries, collector):
    entries["HKLM\\Run\\Old"] = "evil.exe"
    assert [d["value"] for d in collector.poll()] == ["evil.exe"]


def test_removed_entry_is_not_reported_until_it_returns(entries, collector):
    value = entries.pop("HKLM\\Run\\Old")
    assert collector.poll() == []
    entries["HKLM\\Run\\Old"] = value
    assert len(collector.poll()) == 1


def test_failed_read_does_not_make_everything_look_new(entries, collector):
    entries["fail"] = ""
    assert collector.poll() == []
    del entries["fail"]
    assert collector.poll() == []


def test_failing_source_does_not_stop_the_others():
    def broken():
        raise OSError

    values = {}
    collector = PersistenceCollector({"run_key": broken, "scheduled_task": lambda: dict(values)})
    collector.poll()
    values["\\Task"] = None
    assert [d["location"] for d in collector.poll()] == ["\\Task"]


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        ("<Exec><Command>a.exe</Command><Arguments>/x 1</Arguments></Exec>", "a.exe /x 1"),
        ("<Exec><Command>a</Command></Exec><Exec><Command>b</Command></Exec>", "a; b"),
        ("<ComHandler><ClassId>{1}</ClassId></ComHandler>", "COM handler {1}"),
        ("", None),
        ("<broken", None),
    ],
)
def test_describe_task(actions, expected):
    assert describe_task(TASK.format(actions)) == expected
