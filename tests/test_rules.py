"""Tests for the rule engine and for every rule in rules/."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from common.schema import new_event
from server.engine.detector import Detector
from server.engine.rules import RuleError, load_rule, load_rules

ROOT = Path(__file__).parent.parent
RULES = {rule.id: rule for rule in load_rules(ROOT / "rules")}
CASES = yaml.safe_load((Path(__file__).parent / "rule_cases.yaml").read_text("utf-8"))
START = datetime(2026, 1, 15, tzinfo=UTC)

HARMLESS = {
    "process": {
        "pid": 50,
        "ppid": 1,
        "name": "app.exe",
        "exe_path": "C:\\Program Files\\App\\app.exe",
        "cmdline": "app.exe",
        "user": "LAB\\student",
        "sha256": None,
        "parent_name": "explorer.exe",
    },
    "file": {
        "path": "C:\\a.txt",
        "action": "modify",
        "sha256": None,
        "size": 1,
        "process_name": None,
    },
    "persistence": {
        "mechanism": "cron",
        "location": "somewhere",
        "value": "app.exe",
        "process_name": None,
    },
    "network": {
        "pid": 50,
        "process_name": "app.exe",
        "local_addr": "10.0.0.1",
        "remote_addr": "10.0.0.2",
        "remote_port": 443,
        "protocol": "tcp",
        "direction": "outbound",
    },
}


def data_for(event_type, **changes):
    """Event data exactly as the server sees it, after validation."""
    changes = {k: "a" * 64 if v == "HASH" else v for k, v in changes.items()}
    event = new_event(event_type, "lab", "0.2.0", {**HARMLESS[event_type], **changes})
    return event.data.model_dump(mode="json")


def cases(kind):
    return [(rule_id, case) for rule_id, c in CASES.items() for case in c[kind]]


# The rules


def test_every_rule_has_a_matching_and_a_non_matching_case():
    assert CASES.keys() == RULES.keys()
    assert all(c["match"] and c["no_match"] for c in CASES.values())


@pytest.mark.parametrize(("rule_id", "case"), cases("match"))
def test_rule_matches(rule_id, case):
    rule = RULES[rule_id]
    assert rule.matches(rule.event_type, data_for(rule.event_type, **case))


@pytest.mark.parametrize(("rule_id", "case"), cases("no_match"))
def test_rule_does_not_match(rule_id, case):
    rule = RULES[rule_id]
    assert not rule.matches(rule.event_type, data_for(rule.event_type, **case))


@pytest.mark.parametrize("event_type", HARMLESS)
def test_harmless_events_raise_no_alert(event_type):
    detector = Detector(list(RULES.values()))
    assert detector.check("lab", event_type, START, data_for(event_type)) == []


def test_every_rule_is_in_the_docs():
    docs = (ROOT / "docs" / "rules.md").read_text("utf-8")
    for rule in RULES.values():
        [row] = [line for line in docs.splitlines() if line.startswith(f"| {rule.id} ")]
        assert rule.title in row
        assert rule.severity in row
        assert all(technique in row for technique in rule.techniques)


# Thresholds


def change_files(detector, count, host="lab", start=START, step=0.1, name="file"):
    """Report that many changed files and return how many alerts were raised."""
    alerts = []
    for n in range(count):
        data = data_for("file", path=f"C:\\Users\\student\\Downloads\\{name}{n}.docx")
        alerts += detector.check(host, "file", start + timedelta(seconds=n * step), data)
    return [rule.id for rule in alerts]


@pytest.fixture
def detector():
    return Detector([RULES["SL-019"]])


def test_mass_change_raises_one_alert_per_burst(detector):
    assert change_files(detector, 49) == []
    assert change_files(detector, 200, name="other") == ["SL-019"]
    later = START + timedelta(minutes=10)
    assert change_files(detector, 50, start=later) == ["SL-019"]


def test_slow_changes_raise_no_alert(detector):
    assert change_files(detector, 200, step=2) == []


def test_one_busy_file_raises_no_alert(detector):
    data = data_for("file", path="C:\\Users\\student\\Downloads\\log.txt")
    assert not any(detector.check("lab", "file", START, data) for _ in range(200))


def test_hosts_are_counted_separately(detector):
    assert change_files(detector, 30, host="a") == []
    assert change_files(detector, 30, host="b") == []


# The rule language


def rule_text(detection, **changes):
    fields = {
        "id": "SL-900",
        "title": "Test",
        "description": "Test",
        "techniques": ["T1059"],
        "severity": "low",
        "event_type": "process",
        "detection": detection,
        "false_positives": "None",
        **changes,
    }
    return yaml.safe_dump(fields)


def matches(selections, condition, **data):
    rule = load_rule(rule_text({**selections, "condition": condition}))
    return rule.matches("process", data_for("process", **data))


@pytest.mark.parametrize(
    ("key", "wanted", "value", "expected"),
    [
        ("cmdline", "A b", "a B", True),
        ("cmdline", "a", "ab", False),
        ("cmdline|contains", ["x", "B"], "abc", True),
        ("cmdline|contains|all", ["a", "x"], "abc", False),
        ("cmdline|contains|all", ["a", "c"], "abc", True),
        ("cmdline|startswith", "ab", "abc", True),
        ("cmdline|startswith", "bc", "abc", False),
        ("cmdline|endswith", "bc", "abc", True),
        ("cmdline|contains", "a", None, False),
        ("cmdline|exists", True, "a", True),
        ("cmdline|exists", True, None, False),
        ("cmdline|exists", False, None, True),
        ("cmdline|contains", ".*", "abc", False),  # not a pattern, just text
    ],
)
def test_field_tests(key, wanted, value, expected):
    assert matches({"s": {key: wanted}}, "s", cmdline=value) is expected


def test_numbers_are_compared_as_numbers():
    assert matches({"s": {"pid": [4, 50]}}, "s", pid=50)
    assert not matches({"s": {"pid": "50"}}, "s", pid=50)


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("yes and no", False),
        ("yes or no", True),
        ("not no and yes", True),
        ("not (yes or no)", False),
        ("yes or yes and no", True),  # "and" binds tighter than "or"
        ("(yes or yes) and no", False),
        ("not not yes or no", True),
    ],
)
def test_conditions(condition, expected):
    selections = {"yes": {"name": "app.exe"}, "no": {"name": "other.exe"}}
    assert matches(selections, condition) is expected


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ({"s": {"nmae": "a"}, "condition": "s"}, "no field 'nmae'"),
        ({"s": {"name|like": "a"}, "condition": "s"}, "unknown modifier"),
        ({"s": {"name|contains|startswith": "a"}, "condition": "s"}, "unknown modifier"),
        ({"s": {"name": []}, "condition": "s"}, "non-empty"),
        ({"s": {"name|contains": ""}, "condition": "s"}, "non-empty"),
        ({"s": {"name|contains": 5}, "condition": "s"}, "right type"),
        ({"s": {"name|exists": "yes"}, "condition": "s"}, "true or false"),
        ({"s": {}, "condition": "s"}, "at least one field"),
        ({"s": {"name": "a"}}, "needs a condition"),
        ({"s": {"name": "a"}, "condition": ""}, "ends too early"),
        ({"s": {"name": "a"}, "condition": "s and"}, "ends too early"),
        ({"s": {"name": "a"}, "condition": "s s"}, "unexpected"),
        ({"s": {"name": "a"}, "condition": "(s"}, "unclosed"),
        ({"s": {"name": "a"}, "condition": "t"}, "unknown selection"),
        ({"s": {"name": "a"}, "t": {"name": "b"}, "condition": "s"}, "does not use"),
        ({"not": {"name": "a"}, "condition": "not not"}, "cannot be called"),
    ],
)
def test_mistakes_in_detection_are_explained(detection, message):
    with pytest.raises(ValueError, match=message):
        load_rule(rule_text(detection))


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "x"},
        {"severity": "huge"},
        {"techniques": []},
        {"techniques": ["1059"]},
        {"event_type": "registry"},
        {"typo": 1},
        {"threshold": {"count": 5, "seconds": 5, "field": "nothing"}},
    ],
)
def test_mistakes_in_other_fields_are_rejected(changes):
    with pytest.raises(ValueError):
        load_rule(rule_text({"s": {"name": "a"}, "condition": "s"}, **changes))


def test_repeated_keys_are_rejected():
    text = rule_text({"s": {"name": "a"}, "condition": "s"})
    with pytest.raises(ValueError, match="appears twice"):
        load_rule(text.replace("    name: a\n", "    name: a\n    name: b\n"))


def test_loading_names_the_broken_file(tmp_path):
    good = rule_text({"s": {"name": "a"}, "condition": "s"})
    with pytest.raises(RuleError, match="no rules"):
        load_rules(tmp_path)
    (tmp_path / "a.yaml").write_text(good)
    (tmp_path / "b.yaml").write_text(good)
    with pytest.raises(RuleError, match="b.yaml: id SL-900 is already used"):
        load_rules(tmp_path)
    for broken in ("{", "- a list", "", "!!python/object/apply:os.getcwd []"):
        (tmp_path / "b.yaml").write_text(broken)
        with pytest.raises(RuleError, match="b.yaml"):
            load_rules(tmp_path)
