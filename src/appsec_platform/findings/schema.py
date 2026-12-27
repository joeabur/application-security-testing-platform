"""Finding construction helpers shared by scanner adapters.

The output of :func:`build_finding` validates against
``docs/schemas/finding.schema.json``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from appsec_platform.audit.chain import canonical_json
from appsec_platform.core.ids import uuid7_str

SCHEMA_VERSION = "1.0"
SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
CONFIDENCES = ("low", "medium", "high", "unknown")

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HTTP_URL_RE = re.compile(r"^https?://[^\s]+$")


@dataclass(frozen=True)
class TargetRef:
    target_id: str
    scheme: str
    host: str
    port: int

    @classmethod
    def from_allowlist_entry(cls, entry: Any) -> TargetRef:
        return cls(
            target_id=str(entry.id),
            scheme=str(entry.scheme),
            host=str(entry.host),
            port=int(entry.port),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
        }


def sanitize_text(value: str, *, max_length: int = 4000) -> str:
    """Strip control characters and cap length. Used on tool-provided text."""
    cleaned = _CONTROL_RE.sub("", value).replace("\r\n", "\n").replace("\r", "\n")
    if len(cleaned) > max_length:
        return cleaned[: max_length - 1] + "…"
    return cleaned


def valid_references(values: list[str] | None) -> list[str]:
    """Keep only deduplicated http(s) URLs without whitespace."""
    if not values:
        return []
    seen: list[str] = []
    for raw in values:
        if isinstance(raw, str) and _HTTP_URL_RE.match(raw) and raw not in seen:
            seen.append(raw)
    return seen


def fingerprint_for(
    *, rule_key: str, target_id: str, location_key: str, parameter: str | None = None
) -> str:
    payload = {
        "rule_key": rule_key,
        "target_id": target_id,
        "location_key": location_key,
        "parameter": parameter,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def build_finding(
    *,
    finding_id: str | None = None,
    fingerprint: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    cwe: list[int],
    owasp: list[dict[str, str]],
    cvss: dict[str, Any] | None,
    target: TargetRef,
    location: dict[str, Any],
    evidence: dict[str, Any],
    remediation: str | None,
    references: list[str],
    sources: list[dict[str, Any]],
    created_at: datetime | None = None,
) -> dict[str, Any]:
    if severity not in SEVERITIES:
        severity = "unknown"
    if confidence not in CONFIDENCES:
        confidence = "unknown"
    new_id = finding_id or uuid7_str()
    ts = (created_at or datetime.now(UTC)).astimezone(UTC)
    source_entries = [{**source, "finding_id": new_id} for source in sources]
    return {
        "schema_version": SCHEMA_VERSION,
        "id": new_id,
        "fingerprint": fingerprint,
        "title": sanitize_text(title, max_length=300),
        "description": sanitize_text(description),
        "severity": severity,
        "confidence": confidence,
        "cwe": sorted({int(item) for item in cwe}),
        "owasp": owasp,
        "cvss": cvss,
        "target": target.to_dict(),
        "location": location,
        "evidence": evidence,
        "remediation": remediation,
        "references": valid_references(references),
        "sources": source_entries,
        "created_at": ts.isoformat().replace("+00:00", "Z"),
    }


def new_finding_id() -> str:
    return uuid7_str()


__all__ = [
    "SCHEMA_VERSION",
    "TargetRef",
    "build_finding",
    "fingerprint_for",
    "new_finding_id",
    "sanitize_text",
    "valid_references",
]
