from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_platform.audit.chain import (
    GENESIS_HASH,
    compute_entry_hash,
    verify_chain,
    verify_jsonl_chain,
)
from appsec_platform.proxy.audit import JsonlAuditSink, MemoryAuditSink


def _events(count: int = 3) -> list[dict[str, object]]:
    return [
        {
            "ts": f"2026-12-26T00:00:0{i}Z",
            "event_type": "proxy_decision",
            "decision": "allow" if i % 2 == 0 else "block",
            "reason": "ok",
        }
        for i in range(count)
    ]


def test_chain_accepts_untampered_entries() -> None:
    sink = MemoryAuditSink()
    for event in _events():
        sink.record(event)
    result = verify_chain(sink.events)
    assert result.ok is True
    assert result.checked == 3
    assert sink.events[0]["prev_hash"] == GENESIS_HASH


def test_chain_detects_modified_field() -> None:
    sink = MemoryAuditSink()
    for event in _events():
        sink.record(event)
    tampered = [dict(entry) for entry in sink.events]
    tampered[1]["decision"] = "allow"
    tampered[1]["reason"] = "ok"
    result = verify_chain(tampered)
    assert result.ok is False
    assert result.first_invalid_index == 1
    assert result.reason == "entry_hash_mismatch"


def test_chain_detects_deleted_middle_entry() -> None:
    sink = MemoryAuditSink()
    for event in _events(4):
        sink.record(event)
    result = verify_chain([sink.events[0], sink.events[2], sink.events[3]])
    assert result.ok is False
    assert result.first_invalid_index == 1
    assert result.reason == "prev_hash_mismatch"


def test_chain_detects_rehashed_entry_without_updating_next_prev() -> None:
    sink = MemoryAuditSink()
    for event in _events():
        sink.record(event)
    tampered = [dict(entry) for entry in sink.events]
    payload = {k: v for k, v in tampered[0].items() if k not in {"prev_hash", "entry_hash"}}
    payload["decision"] = "block"
    tampered[0]["decision"] = "block"
    tampered[0]["entry_hash"] = compute_entry_hash(GENESIS_HASH, payload)
    result = verify_chain(tampered)
    assert result.ok is False
    assert result.first_invalid_index == 1
    assert result.reason == "prev_hash_mismatch"


def test_chain_rejects_missing_hash_fields() -> None:
    result = verify_chain([{"event_type": "x"}])
    assert result.ok is False
    assert result.reason == "missing_hash"


def test_empty_chain_is_not_ok() -> None:
    result = verify_chain([])
    assert result.ok is False
    assert result.reason == "empty_chain"


def test_jsonl_sink_persists_and_continues_chain_across_restart(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    sink = JsonlAuditSink(path)
    sink.record({"ts": "t0", "decision": "allow"})
    sink.record({"ts": "t1", "decision": "block"})
    restarted = JsonlAuditSink(path)
    restarted.record({"ts": "t2", "decision": "allow"})

    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(lines) == 3
    assert lines[2]["prev_hash"] == lines[1]["entry_hash"]
    assert verify_jsonl_chain(path).ok is True


def test_jsonl_verify_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    sink = JsonlAuditSink(path)
    sink.record({"ts": "t0", "decision": "allow"})
    sink.record({"ts": "t1", "decision": "block"})
    lines = path.read_text().splitlines()
    first = json.loads(lines[0])
    first["decision"] = "block"
    lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")
    result = verify_jsonl_chain(path)
    assert result.ok is False
    assert result.first_invalid_index == 0
    assert result.reason == "entry_hash_mismatch"


def test_jsonl_sink_refuses_to_append_to_corrupt_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"decision": "allow"}\n')
    with pytest.raises(ValueError):
        JsonlAuditSink(path)
