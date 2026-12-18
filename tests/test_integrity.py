"""Tests for the agent's fingerprint of its own code."""

from common import integrity
from common.integrity import CodeWatch, code_hash


def make_code(root):
    for folder in integrity.FOLDERS:
        (root / folder).mkdir()
        (root / folder / "main.py").write_bytes(b"print('hi')\n")


def test_line_endings_do_not_change_the_fingerprint(tmp_path):
    make_code(tmp_path)
    before = code_hash(tmp_path)
    (tmp_path / "agent" / "main.py").write_bytes(b"print('hi')\r\n")
    assert code_hash(tmp_path) == before


def test_changed_added_or_renamed_files_change_it(tmp_path):
    make_code(tmp_path)
    seen = {code_hash(tmp_path)}
    (tmp_path / "agent" / "main.py").write_bytes(b"print('bye')\n")
    seen.add(code_hash(tmp_path))
    (tmp_path / "agent" / "extra.py").write_bytes(b"")
    seen.add(code_hash(tmp_path))
    (tmp_path / "agent" / "extra.py").rename(tmp_path / "agent" / "other.py")
    seen.add(code_hash(tmp_path))
    assert len(seen) == 4


def test_other_files_do_not_count(tmp_path):
    make_code(tmp_path)
    before = code_hash(tmp_path)
    (tmp_path / "agent" / "notes.txt").write_text("x")
    assert code_hash(tmp_path) == before


def test_watch_notices_changes_while_running_but_only_checks_once_a_minute(tmp_path, caplog):
    make_code(tmp_path)
    now = [0.0]
    watch = CodeWatch(tmp_path, clock=lambda: now[0])
    (tmp_path / "agent" / "main.py").write_bytes(b"evil()\n")
    assert watch.current() == watch.at_start
    now[0] += integrity.RECHECK_SECONDS
    assert watch.current() != watch.at_start
    assert "changed while it was running" in caplog.text


def test_real_agent_code_has_a_stable_fingerprint():
    assert code_hash() == code_hash()
    assert len(code_hash()) == 64
