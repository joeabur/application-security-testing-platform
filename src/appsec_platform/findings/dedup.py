"""Fingerprint-based finding deduplication and merge rules (docs/PLAN.md §8.3).

Findings produced by the per-scanner adapters are stored per scan run. When they
are read through the API or rendered into a report, this module groups them by
dedup key and merges duplicates deterministically:

- aliased tool rules share one unified ``rule_key`` and therefore one
  fingerprint (``sha256(canonical_json({rule_key, target_id, location_key,
  parameter}))``);
- unaliased rules keep their stored fingerprint and are never merged across
  tools;
- the primary finding is chosen by configured tool priority and then by
  ``(tool, rule_id, scan_run_id, finding_id)``;
- the merge keeps the highest severity and confidence, the union of sources,
  CWEs, references and (redacted) evidence, and maps OWASP categories by
  rule_key first, CWE second.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from appsec_platform.audit.chain import canonical_json
from appsec_platform.findings.aliases import RuleAliases
from appsec_platform.findings.owasp import OwaspMap
from appsec_platform.findings.schema import fingerprint_for

_SEVERITY_RANK = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_CONFIDENCE_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}
_EVIDENCE_ORDER = ("request_redacted", "response_redacted", "notes")
_CAP_BYTES = 4096
_CAP_MARKER = "…[truncated]"


def _default_cap(text: str) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= _CAP_BYTES:
        return text
    marker_bytes = len(_CAP_MARKER.encode("utf-8"))
    budget = max(0, _CAP_BYTES - marker_bytes)
    return encoded[:budget].decode("utf-8", errors="ignore") + _CAP_MARKER


def location_key_for(location: Mapping[str, Any]) -> str:
    """Normalise a finding location to the dedup location_key."""
    kind = location.get("kind")
    if kind == "endpoint":
        url = location.get("url")
        path = (urlsplit(url).path if isinstance(url, str) else "") or "/"
        if len(path) > 1:
            path = path.rstrip("/") or "/"
        method = str(location.get("method") or "GET").upper()
        return f"{method} {path}"
    if kind == "url":
        url = location.get("url")
        path = (urlsplit(url).path if isinstance(url, str) else "") or "/"
        if len(path) > 1:
            path = path.rstrip("/") or "/"
        return path
    if kind == "file":
        return f"{location.get('file_path', '')}:{location.get('line', '')}"
    if kind == "dependency":
        package = location.get("package")
        pkg = package if isinstance(package, Mapping) else {}
        return f"{location.get('file_path', '')}:{pkg.get('name', '')}@{pkg.get('version', '')}"
    return canonical_json(location)


def _first_source(finding: Mapping[str, Any]) -> Mapping[str, Any]:
    sources = finding.get("sources")
    if not isinstance(sources, list) or not sources or not isinstance(sources[0], Mapping):
        raise ValueError("finding must have at least one source")
    return sources[0]


def _order_key(finding: Mapping[str, Any], aliases: RuleAliases) -> tuple[int, str, str, str, str]:
    source = _first_source(finding)
    tool = str(source.get("tool", ""))
    return (
        aliases.priority_for(tool),
        tool,
        str(source.get("rule_id", "")),
        str(source.get("scan_run_id", "")),
        str(finding.get("id", "")),
    )


def _group_key(finding: Mapping[str, Any], aliases: RuleAliases) -> tuple[str, str | None]:
    source = _first_source(finding)
    tool = str(source.get("tool", ""))
    rule_id = str(source.get("rule_id", ""))
    if not aliases.is_aliased(tool, rule_id):
        # Adapters already compute the canonical fingerprint for unaliased rules.
        return str(finding["fingerprint"]), None
    canonical = aliases.canonical_rule_key(tool, rule_id)
    target = finding.get("target") or {}
    location = finding.get("location") or {}
    parameter_raw = location.get("parameter")
    parameter = parameter_raw if isinstance(parameter_raw, str) and parameter_raw else None
    fingerprint = fingerprint_for(
        rule_key=canonical,
        target_id=str(target.get("target_id", "")),
        location_key=location_key_for(location),
        parameter=parameter,
    )
    return fingerprint, canonical


def _rule_keys_for_lookup(
    ordered: Sequence[tuple[str, str | None, Mapping[str, Any]]],
    aliases: RuleAliases,
) -> list[str]:
    keys: list[str] = []
    for _, canonical, finding in ordered:
        if canonical is not None and canonical not in keys:
            keys.append(canonical)
        for source in finding.get("sources") or []:
            if not isinstance(source, Mapping):
                continue
            tool = str(source.get("tool", ""))
            rule_id = str(source.get("rule_id", ""))
            unified = aliases.canonical_rule_key(tool, rule_id)
            for key in (unified, f"{tool}:{rule_id}"):
                if key not in keys:
                    keys.append(key)
    return keys


def _merge_group(
    fingerprint: str,
    group: list[tuple[str, str | None, Mapping[str, Any]]],
    *,
    aliases: RuleAliases,
    owasp_map: OwaspMap,
    cap_text: Callable[[str], str],
) -> dict[str, Any]:
    ordered = sorted(group, key=lambda item: _order_key(item[2], aliases))
    primary = ordered[0][2]
    ordered_findings = [item[2] for item in ordered]

    severity = max(
        (str(f.get("severity", "unknown")) for f in ordered_findings),
        key=lambda value: _SEVERITY_RANK.get(value, 0),
    )
    confidence = max(
        (str(f.get("confidence", "unknown")) for f in ordered_findings),
        key=lambda value: _CONFIDENCE_RANK.get(value, 0),
    )
    cwes = sorted({int(cwe) for f in ordered_findings for cwe in (f.get("cwe") or [])})

    references: list[str] = []
    for finding in ordered_findings:
        for reference in finding.get("references") or []:
            if isinstance(reference, str) and reference not in references:
                references.append(reference)

    sources: list[dict[str, Any]] = []
    seen_sources: set[tuple[str, str, str]] = set()
    for finding in ordered_findings:
        for source in finding.get("sources") or []:
            if not isinstance(source, Mapping):
                continue
            source_key = (
                str(source.get("tool", "")),
                str(source.get("rule_id", "")),
                str(source.get("scan_run_id", "")),
            )
            if source_key in seen_sources:
                continue
            seen_sources.add(source_key)
            sources.append({**source, "finding_id": str(primary["id"])})

    cvss = next((f.get("cvss") for f in ordered_findings if f.get("cvss") is not None), None)
    remediation = next(
        (f.get("remediation") for f in ordered_findings if f.get("remediation") is not None),
        None,
    )

    evidence: dict[str, str] = {}
    for evidence_key in ("request_redacted", "response_redacted"):
        value = next(
            (
                str(f["evidence"][evidence_key])
                for f in ordered_findings
                if isinstance(f.get("evidence"), Mapping)
                and isinstance(f["evidence"].get(evidence_key), str)
                and f["evidence"][evidence_key]
            ),
            None,
        )
        if value is not None:
            evidence[evidence_key] = cap_text(value)
    notes: list[str] = []
    for finding in ordered_findings:
        raw_evidence = finding.get("evidence")
        if not isinstance(raw_evidence, Mapping):
            continue
        note = raw_evidence.get("notes")
        if isinstance(note, str) and note and note not in notes:
            notes.append(note)
    if notes:
        evidence["notes"] = cap_text("\n---\n".join(notes))

    rule_keys = _rule_keys_for_lookup(ordered, aliases)
    owasp = owasp_map.lookup(rule_keys, cwes)

    target = primary.get("target")
    location = primary.get("location")
    return {
        "schema_version": str(primary.get("schema_version", "1.0")),
        "id": str(primary["id"]),
        "fingerprint": fingerprint,
        "title": str(primary.get("title", "")),
        "description": str(primary.get("description", "")),
        "severity": severity,
        "confidence": confidence,
        "cwe": cwes,
        "owasp": owasp,
        "cvss": copy.deepcopy(cvss),
        "target": copy.deepcopy(target),
        "location": copy.deepcopy(location),
        "evidence": evidence,
        "remediation": remediation,
        "references": references,
        "sources": sources,
        "created_at": str(primary.get("created_at", "")),
    }


def dedupe_findings(
    findings: Sequence[Mapping[str, Any]],
    *,
    aliases: RuleAliases,
    owasp_map: OwaspMap,
    cap_text: Callable[[str], str] | None = None,
) -> list[dict[str, Any]]:
    """Deduplicate/merge findings and apply OWASP mapping.

    The output is deterministic and validates against the Finding schema.
    """
    cap = cap_text or _default_cap
    groups: dict[str, list[tuple[str, str | None, Mapping[str, Any]]]] = {}
    for finding in findings:
        fingerprint, canonical = _group_key(finding, aliases)
        groups.setdefault(fingerprint, []).append((fingerprint, canonical, finding))
    merged = [
        _merge_group(
            fingerprint,
            group,
            aliases=aliases,
            owasp_map=owasp_map,
            cap_text=cap,
        )
        for fingerprint, group in groups.items()
    ]
    merged.sort(
        key=lambda f: (
            -_SEVERITY_RANK.get(str(f.get("severity", "unknown")), 0),
            -_CONFIDENCE_RANK.get(str(f.get("confidence", "unknown")), 0),
            str(f.get("title", "")),
            str(f.get("fingerprint", "")),
            str(f.get("id", "")),
        )
    )
    return merged


__all__ = ["dedupe_findings", "location_key_for"]
