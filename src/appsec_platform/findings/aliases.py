"""Cross-tool rule aliases and deterministic source priority for dedup.

See ``policy/rule_aliases.yaml`` and docs/PLAN.md §8.3. Unknown tools/rules keep
their tool-qualified rule key and are never merged across tools unless an alias
is configured.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml

_TOP_LEVEL_KEYS = frozenset({"version", "source_priority", "aliases"})


@dataclass(frozen=True)
class RuleAliases:
    source_priority: tuple[str, ...]
    aliases: Mapping[str, str]

    def canonical_rule_key(self, tool: str, rule_id: str) -> str:
        qualified = f"{tool}:{rule_id}"
        return self.aliases.get(qualified, qualified)

    def is_aliased(self, tool: str, rule_id: str) -> bool:
        return f"{tool}:{rule_id}" in self.aliases

    def priority_for(self, tool: str) -> int:
        """Lower is higher priority; unknown tools sort after configured ones."""
        try:
            return self.source_priority.index(tool)
        except ValueError:
            return len(self.source_priority)


def _require_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


def load_rule_aliases(path: str | Path) -> RuleAliases:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("rule aliases config must be a YAML mapping")
    unknown = set(raw) - _TOP_LEVEL_KEYS
    if unknown:
        raise ValueError(f"unknown rule aliases config keys: {sorted(unknown)}")
    if raw.get("version") != 1:
        raise ValueError("rule aliases config version must be 1")
    priority_raw = raw.get("source_priority")
    if not isinstance(priority_raw, list) or not priority_raw:
        raise ValueError("source_priority must be a non-empty list")
    priority = tuple(_require_string(item, "source_priority item") for item in priority_raw)
    if len(set(priority)) != len(priority):
        raise ValueError("source_priority entries must be unique")
    aliases_raw = raw.get("aliases")
    if aliases_raw is None:
        aliases_raw = {}
    if not isinstance(aliases_raw, dict):
        raise ValueError("aliases must be a mapping")
    aliases: dict[str, str] = {}
    for key, value in aliases_raw.items():
        qualified = _require_string(key, "alias key")
        if ":" not in qualified:
            raise ValueError(f"alias key must be '<tool>:<rule_id>': {qualified!r}")
        canonical = _require_string(value, "alias value")
        if qualified == canonical:
            raise ValueError(f"alias {qualified!r} maps to itself")
        aliases[qualified] = canonical
    return RuleAliases(
        source_priority=priority,
        aliases=MappingProxyType(aliases),
    )


__all__ = ["RuleAliases", "load_rule_aliases"]
