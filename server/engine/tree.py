"""Rebuilds the process tree around an event from stored process events.

Pids are reused, so every link also has to make sense in time: a parent was seen before its
child, and a child belongs to the process that had the pid when the child started.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

MAX_ANCESTORS = 20
MAX_DEPTH = 10
MAX_NODES = 200

# The process and network collectors run separately, so a connection can be seen slightly
# before the process that opened it.
TOLERANCE = timedelta(seconds=2)


@dataclass(frozen=True)
class Start:
    """One stored process event."""

    id: int
    when: datetime
    data: dict[str, Any]


def _node(start: Start | None, pid: int | None, name: str | None, focus: bool = False) -> dict:
    """A tree node. Without a Start, only the pid and name are known."""
    data = start.data if start else {}
    return {
        "pid": pid,
        "name": name,
        "cmdline": data.get("cmdline"),
        "user": data.get("user"),
        "exe_path": data.get("exe_path"),
        "started": start.when if start else None,
        "focus": focus,
        "children": [],
    }


def _is_parent(parent: Start, child: Start) -> bool:
    name = child.data["parent_name"]
    return name is None or name == parent.data["name"]


def build_tree(
    starts: list[Start], event_id: int, event_type: str, when: datetime, data: dict[str, Any]
) -> dict[str, Any] | None:
    """Return the oldest known ancestor with everything below it that leads to the event.

    `starts` must be in the order the processes started. The process of the event is marked
    with "focus". Returns None if the event does not say which process caused it.
    """
    by_pid: dict[int, list[int]] = {}
    for index, start in enumerate(starts):
        by_pid.setdefault(start.data["pid"], []).append(index)

    focus: int | None = None
    if event_type == "process":
        focus = next((i for i, start in enumerate(starts) if start.id == event_id), None)
        if focus is None:
            return None
    elif data.get("pid") is not None:
        earlier = [i for i in by_pid.get(data["pid"], []) if starts[i].when <= when + TOLERANCE]
        if not earlier:  # it was running before the agent
            return _node(None, data["pid"], data.get("process_name"), focus=True)
        focus = earlier[-1]
    else:
        return None

    top = _descend(starts, by_pid, focus)
    top["focus"] = True
    return _ascend(starts, by_pid, focus, top)


def _descend(starts: list[Start], by_pid: dict[int, list[int]], root: int) -> dict:
    children: dict[int, list[int]] = {}
    for index in range(len(starts)):
        parent = _parent_index(starts, by_pid, index)
        if parent is not None:
            children.setdefault(parent, []).append(index)

    count = 0

    def visit(index: int, depth: int) -> dict:
        nonlocal count
        count += 1
        start = starts[index]
        node = _node(start, start.data["pid"], start.data["name"])
        if depth < MAX_DEPTH:
            for child in children.get(index, []):
                if count >= MAX_NODES:
                    break
                node["children"].append(visit(child, depth + 1))
        return node

    return visit(root, 0)


def _parent_index(starts: list[Start], by_pid: dict[int, list[int]], index: int) -> int | None:
    """The last process that had the parent's pid before this one started."""
    child = starts[index]
    earlier = [i for i in by_pid.get(child.data["ppid"], []) if i < index]
    if earlier and _is_parent(starts[earlier[-1]], child):
        return earlier[-1]
    return None


def _ascend(starts: list[Start], by_pid: dict[int, list[int]], index: int, top: dict) -> dict:
    for _ in range(MAX_ANCESTORS):
        data = starts[index].data
        parent = _parent_index(starts, by_pid, index)
        if parent is None:
            if data["ppid"] is None or data["parent_name"] is None:
                return top
            above = _node(None, data["ppid"], data["parent_name"])
            above["children"].append(top)
            return above
        above = _node(starts[parent], starts[parent].data["pid"], starts[parent].data["name"])
        above["children"].append(top)
        top, index = above, parent
    return top
