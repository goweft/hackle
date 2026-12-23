"""Tests for the audit log's hash chain (audit.py)."""
from __future__ import annotations

from hackle.audit import AuditLogger


def test_audit_chain_survives_long_entries(tmp_path):
    """The logger reads the last line back to hash it. It used to read only
    the final 4 KB, so any longer entry left the next one with a wrong hash
    and an untouched log failed verification."""
    for size in (*range(3700, 4200, 7), 8192, 50_000, 1_000_000):
        log = AuditLogger(log_dir=tmp_path / str(size))
        log.log_tool_call("a", "write_file", {"content": "x " * (size // 2)})
        log.log_tool_call("a", "read_file", {"path": "f"})
        valid, count, msg = log.verify_chain()
        assert (valid, count) == (True, 2), f"{size}: {msg}"


def test_audit_chain_survives_long_entries_across_restarts(tmp_path):
    for i, size in enumerate((10, 9000, 20, 5000, 5000, 30)):
        log = AuditLogger(log_dir=tmp_path)
        log.log_tool_call("a", "write_file", {"content": "\u00e9\n\" " * size, "n": i})
    valid, count, msg = log.verify_chain()
    assert (valid, count) == (True, 6), msg


def test_audit_chain_still_detects_a_tampered_long_entry(tmp_path):
    log = AuditLogger(log_dir=tmp_path)
    log.log_tool_call("a", "write_file", {"content": "x " * 5000})
    log.log_tool_call("a", "read_file", {"path": "f"})
    path = tmp_path / "audit.jsonl"
    # The first byte of the content: outside the 4 KB that used to be hashed.
    path.write_text(path.read_text().replace('"x x', '"y x', 1))
    assert log.verify_chain()[0] is False
