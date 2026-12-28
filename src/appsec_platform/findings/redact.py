"""Evidence redaction and size capping (see docs/PLAN.md §8.2).

Rules live in ``config/redaction.yaml``. Evidence is always passed through a
:class:`Redactor` before it is attached to a finding, so tool/target-derived
strings (request/response bodies, headers, notes) never store seeded secrets or
identifiers in clear text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

EVIDENCE_KEYS = frozenset({"request_redacted", "response_redacted", "notes"})


class RedactionRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    pattern: str = Field(min_length=1)
    replacement: str

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from exc
        return value


class RedactionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    replacement: str = Field(min_length=1)
    max_evidence_bytes: int = Field(gt=0, le=1_000_000)
    truncation_marker: str = Field(min_length=1)
    rules: list[RedactionRule] = Field(min_length=1)

    @field_validator("rules")
    @classmethod
    def _unique_rule_names(cls, value: list[RedactionRule]) -> list[RedactionRule]:
        names = [rule.name for rule in value]
        if len(names) != len(set(names)):
            raise ValueError("duplicate redaction rule names")
        return value


def load_redaction_config(path: str | Path) -> RedactionConfig:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return RedactionConfig.model_validate(raw)


@dataclass(frozen=True)
class Redactor:
    """Applies the configured regex rules and caps evidence field size."""

    config: RedactionConfig

    def redact_text(self, text: str) -> str:
        result = text
        for rule in self.config.rules:
            try:
                result = re.sub(rule.pattern, rule.replacement, result)
            except re.error as exc:  # pragma: no cover - validated at load time
                raise ValueError(f"invalid redaction rule {rule.name}: {exc}") from exc
        return self.cap_text(result)

    def cap_text(self, text: str) -> str:
        """Truncate to ``max_evidence_bytes`` UTF-8 bytes with a marker."""
        encoded = text.encode("utf-8")
        limit = self.config.max_evidence_bytes
        if len(encoded) <= limit:
            return text
        marker = self.config.truncation_marker
        marker_bytes = len(marker.encode("utf-8"))
        budget = max(0, limit - marker_bytes)
        truncated = encoded[:budget].decode("utf-8", errors="ignore")
        return truncated + marker

    def redact_evidence(self, evidence: dict[str, Any]) -> dict[str, Any]:
        """Redact and cap every string value; keys must be valid evidence keys."""
        unknown = set(evidence) - EVIDENCE_KEYS
        if unknown:
            raise ValueError(f"unsupported evidence keys: {sorted(unknown)}")
        cleaned: dict[str, Any] = {}
        for key, value in evidence.items():
            if value is None:
                continue
            if not isinstance(value, str):
                raise ValueError(f"evidence field {key!r} must be a string")
            cleaned[key] = self.redact_text(value)
        return cleaned


def mask_identifier(value: str, *, keep: int = 8) -> str:
    """Mask an object identifier consistently: first ``keep`` chars + ellipsis.

    Short identifiers are masked completely so the full value is never shown.
    """
    if not value:
        return ""
    if len(value) <= keep:
        return "…"
    return value[:keep] + "…"


def load_redactor(path: str | Path) -> Redactor:
    return Redactor(load_redaction_config(path))


__all__ = [
    "EVIDENCE_KEYS",
    "RedactionConfig",
    "RedactionRule",
    "Redactor",
    "load_redaction_config",
    "load_redactor",
    "mask_identifier",
]
