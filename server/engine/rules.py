"""Loads detection rules from YAML and matches them against events. Format: docs/rules.md.

Everything that can be wrong with a rule is checked while loading, because a rule that
silently never matches is worse than a server that refuses to start.
"""

import re
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, model_validator

from common import schema

Data = dict[str, Any]
Matcher = Callable[[Data], bool]
Severity = Literal["low", "medium", "high", "critical"]
ResponseAction = Literal["kill_process", "quarantine_file"]
# Which events name something that the action can work on.
RESPONSE_EVENTS = {"kill_process": {"process", "network"}, "quarantine_file": {"file", "process"}}

_FIELDS = {
    "process": schema.ProcessData,
    "file": schema.FileData,
    "persistence": schema.PersistenceData,
    "network": schema.NetworkData,
}


class RuleError(Exception):
    """A rule file is wrong. The message says which one and why."""


# Comparing one event value with one rule value. Both are lower case if they are text.
# Regular expressions are left out: attackers choose the text, and some patterns can be
# made to run for minutes on the right input.
_TESTS: dict[str, Callable[[Any, Any], bool]] = {
    "equals": lambda value, wanted: value == wanted,
    "contains": lambda value, wanted: wanted in value,
    "startswith": lambda value, wanted: value.startswith(wanted),
    "endswith": lambda value, wanted: value.endswith(wanted),
}


def _lower(value: Any) -> Any:
    return value.lower() if isinstance(value, str) else value


def _compile_field(key: str, wanted: Any, event_type: str) -> Matcher:
    """Compile one line such as `cmdline|contains|all: [a, b]`."""
    name, *modifiers = key.split("|")
    if name not in _FIELDS[event_type].model_fields:
        raise ValueError(f"{event_type} events have no field {name!r}")
    if modifiers == ["exists"]:
        if not isinstance(wanted, bool):
            raise ValueError(f"{key}: must be true or false")
        return lambda data: (data[name] is not None) is wanted

    need_all = modifiers[-1:] == ["all"]
    if need_all:
        modifiers.pop()
    test_name = modifiers.pop() if modifiers else "equals"
    if modifiers or test_name not in _TESTS:
        raise ValueError(f"{key}: unknown modifier")
    test = _TESTS[test_name]

    options = wanted if isinstance(wanted, list) else [wanted]
    allowed = (str, int) if test_name == "equals" else (str,)
    if not options or any(
        not isinstance(o, allowed) or isinstance(o, bool) or o == "" for o in options
    ):
        raise ValueError(f"{key}: needs one or more non-empty values of the right type")
    options = [_lower(option) for option in options]
    combine = all if need_all else any

    def match(data: Data) -> bool:
        value = _lower(data[name])
        if value is None or (test_name != "equals" and not isinstance(value, str)):
            return False  # unknown never matches
        return combine(test(value, option) for option in options)

    return match


def _compile_selection(selection: Any, event_type: str) -> Matcher:
    """Every line of a selection must match."""
    if not isinstance(selection, dict) or not selection:
        raise ValueError("a selection must list at least one field")
    matchers = [_compile_field(str(k), v, event_type) for k, v in selection.items()]
    return lambda data: all(match(data) for match in matchers)


def _compile_condition(text: str, selections: dict[str, Matcher]) -> Matcher:
    """Compile `a and not (b or c)`. `not` binds tightest, then `and`, then `or`."""
    tokens = re.findall(r"\w+|[^\w\s]", text)
    used: set[str] = set()

    def parse_or() -> Matcher:
        left = parse_and()
        while tokens[:1] == ["or"]:
            tokens.pop(0)
            left = _either(left, parse_and())
        return left

    def parse_and() -> Matcher:
        left = parse_not()
        while tokens[:1] == ["and"]:
            tokens.pop(0)
            left = _both(left, parse_not())
        return left

    def parse_not() -> Matcher:
        if not tokens:
            raise ValueError("condition ends too early")
        token = tokens.pop(0)
        if token == "not":  # noqa: S105 - a word in a condition, not a password
            inner = parse_not()
            return lambda data: not inner(data)
        if token == "(":  # noqa: S105
            inner = parse_or()
            if tokens[:1] != [")"]:
                raise ValueError("condition has an unclosed bracket")
            tokens.pop(0)
            return inner
        if token not in selections:
            raise ValueError(f"condition uses unknown selection {token!r}")
        used.add(token)
        return selections[token]

    result = parse_or()
    if tokens:
        raise ValueError(f"condition has unexpected {tokens[0]!r}")
    if unused := selections.keys() - used:
        raise ValueError(f"condition does not use {sorted(unused)}")
    return result


def _both(left: Matcher, right: Matcher) -> Matcher:
    return lambda data: left(data) and right(data)


def _either(left: Matcher, right: Matcher) -> Matcher:
    return lambda data: left(data) or right(data)


class Threshold(BaseModel):
    """Alert only once `count` different values of `field` match within `seconds`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    count: Annotated[int, Field(ge=2, le=10_000)]
    seconds: Annotated[int, Field(ge=1, le=3600)]
    field: str


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Annotated[str, Field(pattern=r"^SL-\d{3}$")]
    title: Annotated[str, Field(min_length=1, max_length=200)]
    description: Annotated[str, Field(min_length=1)]
    techniques: Annotated[
        list[Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]], Field(min_length=1)
    ]
    severity: Severity
    event_type: Literal["process", "file", "persistence", "network"]
    detection: dict[str, Any]
    threshold: Threshold | None = None
    # Requested by itself for every alert. The agent only simulates it unless enabled.
    response: ResponseAction | None = None
    false_positives: Annotated[str, Field(min_length=1)]

    _match: Matcher = PrivateAttr()

    @model_validator(mode="after")
    def _compile(self) -> "Rule":
        condition = self.detection.get("condition")
        if not isinstance(condition, str):
            raise ValueError("detection needs a condition")
        selections = {
            name: _compile_selection(selection, self.event_type)
            for name, selection in self.detection.items()
            if name != "condition"
        }
        if reserved := selections.keys() & {"and", "or", "not"}:
            raise ValueError(f"a selection cannot be called {sorted(reserved)}")
        self._match = _compile_condition(condition, selections)
        if self.threshold and (self.threshold.field not in _FIELDS[self.event_type].model_fields):
            raise ValueError(f"threshold uses unknown field {self.threshold.field!r}")
        if self.response and self.event_type not in RESPONSE_EVENTS[self.response]:
            raise ValueError(f"{self.response} does not work on {self.event_type} events")
        return self

    def matches(self, event_type: str, data: Data) -> bool:
        return event_type == self.event_type and self._match(data)


class _StrictLoader(yaml.SafeLoader):
    """YAML keeps only the last of two equal keys, which would silently drop a check."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        keys = [self.construct_object(key, deep=True) for key, _ in node.value]
        for key in keys:
            if keys.count(key) > 1:
                raise ValueError(f"{key!r} appears twice")
        return super().construct_mapping(node, deep)


def load_rule(text: str) -> Rule:
    # _StrictLoader is a SafeLoader, so a rule file cannot run code.
    return Rule.model_validate(yaml.load(text, Loader=_StrictLoader))  # noqa: S506


def load_rules(folder: Path) -> list[Rule]:
    """Load every .yaml file in a folder, sorted by rule id."""
    rules: dict[str, Rule] = {}
    for path in sorted(folder.glob("*.yaml")):
        try:
            rule = load_rule(path.read_text("utf-8"))
        except ValidationError as error:
            problems = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'rule'}: {e['msg']}" for e in error.errors()
            )
            raise RuleError(f"{path.name}: {problems}") from error
        except (yaml.YAMLError, ValueError, OSError) as error:
            raise RuleError(f"{path.name}: {error}") from error
        if rule.id in rules:
            raise RuleError(f"{path.name}: id {rule.id} is already used")
        rules[rule.id] = rule
    if not rules:
        raise RuleError(f"no rules found in {folder}")
    return [rules[rule_id] for rule_id in sorted(rules)]
