"""File collector tests. Changes are recorded directly; test_live.py uses real ones."""

import hashlib
from types import SimpleNamespace

import pytest

from agent.collectors.file import MAX_WAIT_SECONDS, FileCollector, _Handler, is_executable
from common.schema import new_event


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def collector(clock, tmp_path):
    collector = FileCollector([], ignore=[tmp_path / "events.jsonl"], clock=clock)
    yield collector
    collector.close()


def settled(collector, clock):
    clock.now += 1.5
    return [(d["action"], d["sha256"], d["size"]) for d in collector.poll()]


def test_new_executable_is_reported_once_with_its_final_hash(collector, clock, tmp_path):
    path = tmp_path / "a.exe"
    collector.record(str(path), "create")
    path.write_bytes(b"half")
    clock.now += 0.5
    collector.record(str(path), "modify")
    assert collector.poll() == []  # still being written
    path.write_bytes(b"complete")
    digest = hashlib.sha256(b"complete").hexdigest()
    assert settled(collector, clock) == [("create", digest, 8)]
    assert settled(collector, clock) == []


def test_other_files_are_not_hashed(collector, clock, tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("hi")
    collector.record(str(path), "modify")
    assert settled(collector, clock) == [("modify", None, 2)]


def test_file_that_never_settles_is_still_reported(collector, clock, tmp_path):
    path = tmp_path / "log.txt"
    path.write_text("x")
    reported = []
    while clock.now <= MAX_WAIT_SECONDS:
        collector.record(str(path), "modify")
        reported += collector.poll()
        clock.now += 0.5
    assert len(reported) == 1


def test_dropped_and_deleted_file_gives_both_events(collector, clock, tmp_path):
    path = str(tmp_path / "gone.exe")
    collector.record(path, "create")
    collector.record(path, "modify")
    collector.record(path, "delete")
    assert settled(collector, clock) == [("create", None, None), ("delete", None, None)]


def test_own_log_is_ignored(collector, clock, tmp_path):
    collector.record(str(tmp_path / "events.jsonl"), "modify")
    assert settled(collector, clock) == []


def test_agent_folders_such_as_quarantine_are_ignored(clock, tmp_path):
    collector = FileCollector([], ignore_folders=[tmp_path / "quarantine"], clock=clock)
    collector.record(str(tmp_path / "quarantine" / "1.bin"), "create")
    collector.record(str(tmp_path / "quarantine-notes.txt"), "create")  # only the folder itself
    clock.now += 2
    assert [d["path"] for d in collector.poll()] == [str(tmp_path / "quarantine-notes.txt")]
    collector.close()


def test_folders_are_not_reported(collector, clock, tmp_path):
    collector.record(str(tmp_path), "modify")
    assert settled(collector, clock) == []


def test_hostile_file_name_still_gives_a_valid_event(collector, clock):
    collector.record("C:\\bad\ud800.exe", "create")
    clock.now += 2
    [data] = collector.poll()
    assert new_event("file", "lab", "0.1.0", data).data.path == "C:\\bad?.exe"


def test_rename_is_a_delete_and_a_create():
    recorded = []
    handler = _Handler(lambda *change: recorded.append(change))
    event = {"is_directory": False, "event_type": "moved", "src_path": "a.part"}
    handler.on_any_event(SimpleNamespace(**event, dest_path="a.exe"))
    assert recorded == [("a.part", "delete"), ("a.exe", "create")]


def test_missing_folder_is_skipped_with_a_warning(tmp_path, caplog):
    FileCollector([tmp_path / "missing"]).close()
    assert "cannot watch" in caplog.text


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("a.EXE", b"", True),
        ("a.ps1", b"", True),
        ("photo.jpg", b"MZ\x90\x00", True),  # a renamed program
        ("photo.jpg", b"\xff\xd8", False),
    ],
)
def test_is_executable(tmp_path, name, content, expected):
    path = tmp_path / name
    path.write_bytes(content)
    assert is_executable(str(path)) is expected
