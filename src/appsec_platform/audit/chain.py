"""Hash chain for tamper-evident audit logs.

Each entry stores ``prev_hash`` (the previous entry's hash, or 64 zeros for the
first entry) and ``entry_hash = sha256(prev_hash || canonical_json(payload))``.
The payload is every event field except ``seq``, ``prev_hash`` and
``entry_hash``.

Any modification, insertion, deletion or reordering of entries breaks the
chain and is reported by :func:`verify_chain`.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
_CHAIN_FIELDS = frozenset({"seq", "prev_hash", "entry_hash"})


def canonical_json(payload: Mapping[str, Any]) -> str:
    """Deterministic JSON encoding used as hash input."""
    return json.dumps(
        dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def compute_entry_hash(prev_hash: str, payload: Mapping[str, Any]) -> str:
    basis = prev_hash + canonical_json(payload)
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    first_invalid_index: int | None = None
    reason: str | None = None
    detail: str | None = None


def verify_chain(entries: Iterable[Mapping[str, Any]]) -> ChainVerification:
    """Verify a hash chain. ``entries`` must be in append order."""
    prev = GENESIS_HASH
    checked = 0
    for index, raw in enumerate(entries):
        entry = dict(raw)
        stated_prev = entry.get("prev_hash")
        stated_hash = entry.get("entry_hash")
        if not isinstance(stated_prev, str) or not isinstance(stated_hash, str):
            return ChainVerification(
                ok=False,
                checked=checked,
                first_invalid_index=index,
                reason="missing_hash",
                detail=f"entry {index} has no prev_hash/entry_hash",
            )
        if stated_prev != prev:
            return ChainVerification(
                ok=False,
                checked=checked,
                first_invalid_index=index,
                reason="prev_hash_mismatch",
                detail=f"entry {index} prev_hash does not match previous entry_hash",
            )
        payload = {key: value for key, value in entry.items() if key not in _CHAIN_FIELDS}
        expected = compute_entry_hash(stated_prev, payload)
        if expected != stated_hash:
            return ChainVerification(
                ok=False,
                checked=checked,
                first_invalid_index=index,
                reason="entry_hash_mismatch",
                detail=f"entry {index} content does not match entry_hash",
            )
        prev = stated_hash
        checked += 1
    if checked == 0:
        return ChainVerification(ok=False, checked=0, reason="empty_chain", detail="no entries")
    return ChainVerification(ok=True, checked=checked)


def verify_jsonl_chain(path: str | Path) -> ChainVerification:
    """Verify a JSONL audit file written by ``JsonlAuditSink``."""
    entries: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                return ChainVerification(
                    ok=False,
                    checked=line_no - 1,
                    first_invalid_index=line_no - 1,
                    reason="invalid_json",
                    detail=f"line {line_no} is not valid JSON",
                )
            if not isinstance(parsed, dict):
                return ChainVerification(
                    ok=False,
                    checked=line_no - 1,
                    first_invalid_index=line_no - 1,
                    reason="invalid_json",
                    detail=f"line {line_no} is not an object",
                )
            entries.append(parsed)
    return verify_chain(entries)
