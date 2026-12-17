"""Tests for the event schema in common/schema.py."""

import copy
import json
import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from agent import __version__
from common.schema import new_event, parse_event

DOC = Path(__file__).parent.parent / "docs" / "event-schema.md"
EXAMPLES = {
    event["event_type"]: event
    for event in map(
        json.loads, re.findall(r"```json\n(.*?)```", DOC.read_text(encoding="utf-8"), re.DOTALL)
    )
}
EVENT_TYPES = ["process", "file", "persistence", "network"]
NULLABLE = {
    "process": {"ppid", "exe_path", "cmdline", "user", "sha256", "parent_name"},
    "file": {"sha256", "size", "process_name"},
    "persistence": {"value", "process_name"},
    "network": {"pid", "process_name"},
}
DATA_FIELDS = [(t, f) for t in EVENT_TYPES for f in EXAMPLES[t]["data"]]


def changed(event_type, /, *, data=None, **fields):
    """Return a documented example with some fields replaced."""
    event = copy.deepcopy(EXAMPLES[event_type])
    event.update(fields)
    event["data"].update(data or {})
    return event


def assert_rejected(event, field):
    with pytest.raises(ValidationError) as error:
        parse_event(event)
    assert any(field in e["loc"] for e in error.value.errors()), error.value


def test_docs_have_an_example_of_every_type():
    assert sorted(EXAMPLES) == sorted(EVENT_TYPES)


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_json_round_trip_keeps_every_value(event_type):
    event = parse_event(json.dumps(EXAMPLES[event_type]))
    assert json.loads(event.model_dump_json()) == EXAMPLES[event_type]


@pytest.mark.parametrize("field", list(EXAMPLES["process"]))
def test_common_fields_are_required(field):
    event = changed("process")
    del event[field]
    with pytest.raises(ValidationError):
        parse_event(event)


@pytest.mark.parametrize(("event_type", "field"), DATA_FIELDS)
def test_data_fields_are_required(event_type, field):
    event = changed(event_type)
    del event["data"][field]
    assert_rejected(event, field)


@pytest.mark.parametrize(("event_type", "field"), DATA_FIELDS)
def test_only_documented_fields_accept_null(event_type, field):
    event = changed(event_type, data={field: None})
    if field in NULLABLE[event_type]:
        assert getattr(parse_event(event).data, field) is None
    else:
        assert_rejected(event, field)


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_unknown_fields_are_rejected(event_type):
    assert_rejected(changed(event_type, surprise=1), "surprise")
    assert_rejected(changed(event_type, data={"surprise": 1}), "surprise")


def test_data_must_match_event_type():
    with pytest.raises(ValidationError):
        parse_event(changed("process", event_type="network"))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("event_id", "not-a-uuid"),
        ("host_id", ""),
        ("host_id", "bad host"),
        ("host_id", "a" * 129),
        ("timestamp", "2026-01-15T10:30:00"),  # no offset
        ("timestamp", "2026-01-15T10:30:00+05:30"),  # not UTC
        ("timestamp", "2026-01-15"),
        ("timestamp", "2026-13-45T10:30:00Z"),
        ("timestamp", 1768473000),
        ("timestamp", "1768473000"),
        ("agent_version", "v1"),
    ],
)
def test_bad_common_values_are_rejected(field, value):
    assert_rejected(changed("process", **{field: value}), field)


def test_unknown_event_type_is_rejected():
    with pytest.raises(ValidationError):
        parse_event(changed("process", event_type="registry"))


@pytest.mark.parametrize(
    ("event_type", "field", "value"),
    [
        ("process", "pid", -1),
        ("process", "pid", "4312"),
        ("process", "pid", True),
        ("process", "pid", 2**32),
        ("process", "name", ""),
        ("process", "cmdline", "a" * 32769),
        ("process", "sha256", "abc"),
        ("process", "sha256", "E" * 64),
        ("file", "action", "rename"),
        ("file", "size", -1),
        ("persistence", "mechanism", "magic"),
        ("network", "local_addr", "localhost"),
        ("network", "remote_addr", "999.1.1.1"),
        ("network", "remote_port", 0),
        ("network", "remote_port", 65536),
        ("network", "protocol", "icmp"),
    ],
)
def test_bad_data_values_are_rejected(event_type, field, value):
    assert_rejected(changed(event_type, data={field: value}), field)


@pytest.mark.parametrize("address", ["::1", "fe80::1%12", "2001:db8::1"])
def test_ipv6_addresses_are_accepted(address):
    event = parse_event(changed("network", data={"remote_addr": address}))
    assert str(event.data.remote_addr) == address


def test_invalid_json_is_rejected():
    with pytest.raises(ValidationError):
        parse_event("{not json")


def test_events_cannot_be_modified():
    event = parse_event(EXAMPLES["process"])
    with pytest.raises(ValidationError):
        event.host_id = "other"


def test_new_event_fills_in_id_and_utc_time():
    before = datetime.now(UTC)
    first = new_event("process", "lab-win11", __version__, EXAMPLES["process"]["data"])
    second = new_event("process", "lab-win11", __version__, EXAMPLES["process"]["data"])
    assert first.event_id != second.event_id
    assert before <= first.timestamp <= datetime.now(UTC)
    assert parse_event(first.model_dump_json()) == first


def test_new_event_rejects_bad_data():
    with pytest.raises(ValidationError):
        new_event("process", "lab-win11", __version__, {"pid": 1})


def test_datetime_objects_must_be_utc():
    local = datetime(2026, 1, 15, tzinfo=timezone(timedelta(hours=5)))
    assert_rejected(changed("process", timestamp=local), "timestamp")
    assert_rejected(changed("process", timestamp=datetime(2026, 1, 15)), "timestamp")
