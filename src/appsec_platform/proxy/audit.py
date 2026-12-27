"""Append-only, hash-chained audit sinks for the egress proxy."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol

from appsec_platform.audit.chain import GENESIS_HASH, compute_entry_hash


class AuditSink(Protocol):
    def record(self, event: Mapping[str, Any]) -> None: ...


class MemoryAuditSink:
    """In-memory hash-chained sink used by tests."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._prev_hash = GENESIS_HASH

    def record(self, event: Mapping[str, Any]) -> None:
        with self._lock:
            payload = dict(event)
            entry = dict(payload)
            entry["prev_hash"] = self._prev_hash
            entry["entry_hash"] = compute_entry_hash(self._prev_hash, payload)
            self._prev_hash = entry["entry_hash"]
            self.events.append(entry)


class JsonlAuditSink:
    """Append one hash-chained JSON object per line (never rewrites old lines).

    On restart the chain continues from the last entry in the existing file.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev_hash = self._load_prev_hash()

    def _load_prev_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS_HASH
        last_line = ""
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line
        if not last_line:
            return GENESIS_HASH
        parsed = json.loads(last_line)
        prev = parsed.get("entry_hash") if isinstance(parsed, dict) else None
        if not isinstance(prev, str) or len(prev) != 64:
            raise ValueError("existing audit log has no valid entry_hash; refusing to append")
        return prev

    def record(self, event: Mapping[str, Any]) -> None:
        with self._lock:
            payload = dict(event)
            entry = dict(payload)
            entry["prev_hash"] = self._prev_hash
            entry["entry_hash"] = compute_entry_hash(self._prev_hash, payload)
            line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                # fsync so a crash cannot lose an audited decision silently.
                os.fsync(handle.fileno())
            self._prev_hash = entry["entry_hash"]
