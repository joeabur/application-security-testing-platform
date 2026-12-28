"""OWASP Top 10:2025 / API Security Top 10:2023 mapping (docs/PLAN.md §8.4).

The mapping table lives in ``policy/owasp_map.yaml``. Lookup is by unified
rule_key first and CWE second; findings with no matching entry stay explicitly
unmapped (``owasp: []``), never guessed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml

_TOP_LEVEL_KEYS = frozenset({"version", "frameworks", "rules", "cwes"})
_ENTRY_KEYS = frozenset({"framework", "id"})


@dataclass(frozen=True)
class OwaspMap:
    frameworks: Mapping[str, Mapping[str, str]]
    rules: Mapping[str, tuple[tuple[str, str], ...]]
    cwes: Mapping[int, tuple[tuple[str, str], ...]]

    def lookup(self, rule_keys: Sequence[str], cwes: Sequence[int]) -> list[dict[str, str]]:
        """Return mapped categories: rule_key matches first, then CWE matches."""
        rule_entries: list[tuple[str, str]] = []
        for rule_key in rule_keys:
            rule_entries.extend(self.rules.get(rule_key, ()))
        if rule_entries:
            return self._serialize(rule_entries)
        cwe_entries: list[tuple[str, str]] = []
        for cwe in cwes:
            cwe_entries.extend(self.cwes.get(int(cwe), ()))
        return self._serialize(cwe_entries)

    def _serialize(self, entries: Sequence[tuple[str, str]]) -> list[dict[str, str]]:
        unique = sorted(set(entries))
        return [
            {
                "framework": framework,
                "id": category_id,
                "name": self.frameworks[framework][category_id],
            }
            for framework, category_id in unique
        ]


def _parse_frameworks(raw: Any) -> dict[str, dict[str, str]]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError("frameworks must be a non-empty mapping")
    frameworks: dict[str, dict[str, str]] = {}
    for framework, categories in raw.items():
        name = framework if isinstance(framework, str) else ""
        if not name.strip():
            raise ValueError("framework names must be non-empty strings")
        if not isinstance(categories, dict) or not categories:
            raise ValueError(f"framework {name!r} must map ids to names")
        parsed: dict[str, str] = {}
        for category_id, category_name in categories.items():
            if not isinstance(category_id, str) or not category_id.strip():
                raise ValueError(f"invalid category id in framework {name!r}")
            if not isinstance(category_name, str) or not category_name.strip():
                raise ValueError(f"invalid category name for {name}:{category_id}")
            parsed[category_id] = category_name
        frameworks[name] = parsed
    return frameworks


def _parse_entries(
    raw_entries: Any,
    frameworks: Mapping[str, Mapping[str, str]],
    label: str,
) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ValueError(f"{label} must be a non-empty list")
    parsed: list[tuple[str, str]] = []
    for entry in raw_entries:
        if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
            raise ValueError(f"{label} entries must have exactly framework and id")
        framework = entry.get("framework")
        category_id = entry.get("id")
        if not isinstance(framework, str) or framework not in frameworks:
            raise ValueError(f"{label} references unknown framework {framework!r}")
        if not isinstance(category_id, str) or category_id not in frameworks[framework]:
            raise ValueError(f"{label} references unknown category {category_id!r}")
        pair = (framework, category_id)
        if pair in parsed:
            raise ValueError(f"{label} contains duplicate entry {pair}")
        parsed.append(pair)
    return tuple(parsed)


def load_owasp_map(path: str | Path) -> OwaspMap:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("OWASP map config must be a YAML mapping")
    unknown = set(raw) - _TOP_LEVEL_KEYS
    if unknown:
        raise ValueError(f"unknown OWASP map config keys: {sorted(unknown)}")
    if raw.get("version") != 1:
        raise ValueError("OWASP map config version must be 1")
    frameworks = _parse_frameworks(raw.get("frameworks"))

    rules_raw = raw.get("rules") or {}
    if not isinstance(rules_raw, dict):
        raise ValueError("rules must be a mapping")
    rules: dict[str, tuple[tuple[str, str], ...]] = {}
    for rule_key, entries in rules_raw.items():
        if not isinstance(rule_key, str) or not rule_key.strip():
            raise ValueError("rule mapping keys must be non-empty strings")
        rules[rule_key] = _parse_entries(entries, frameworks, f"rule {rule_key!r}")

    cwes_raw = raw.get("cwes") or {}
    if not isinstance(cwes_raw, dict):
        raise ValueError("cwes must be a mapping")
    cwes: dict[int, tuple[tuple[str, str], ...]] = {}
    for cwe, entries in cwes_raw.items():
        if isinstance(cwe, bool) or not isinstance(cwe, int) or cwe < 1:
            raise ValueError(f"CWE keys must be positive integers: {cwe!r}")
        cwes[cwe] = _parse_entries(entries, frameworks, f"CWE {cwe}")

    return OwaspMap(
        frameworks=MappingProxyType(
            {name: MappingProxyType(cats) for name, cats in frameworks.items()}
        ),
        rules=MappingProxyType(rules),
        cwes=MappingProxyType(cwes),
    )


__all__ = ["OwaspMap", "load_owasp_map"]
