"""Semgrep JSON output parser and exit-code mapping.

Exit codes (semgrep scan --error, see https://semgrep.dev/docs/getting-started/cli):
- 0: scan ran, no findings (PASS)
- 1: scan ran, findings reported (FAIL)
- anything else, timeout, missing/unparseable output, or ``errors`` non-empty: ERROR
"""

from __future__ import annotations

import json
import posixpath
import re
from datetime import datetime
from typing import Any

from appsec_platform.findings.schema import TargetRef, build_finding, fingerprint_for, sanitize_text
from appsec_platform.scanners.base import ScanOutcome

TOOL = "semgrep"
_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_CONFIDENCE = {"low": "low", "medium": "medium", "high": "high"}


def _relative_path(raw: str, source_root: str) -> str:
    prefix = source_root.rstrip("/") + "/"
    rel = raw[len(prefix) :] if raw.startswith(prefix) else raw
    rel = rel.replace("\\", "/").lstrip("/")
    normalized = posixpath.normpath(rel)
    if normalized in ("", ".") or normalized.startswith(".."):
        return posixpath.basename(rel) or "unknown"
    return normalized


def _parse_cwes(metadata: dict[str, Any]) -> list[int]:
    raw = metadata.get("cwe")
    values: list[str] = []
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, list):
        values = [item for item in raw if isinstance(item, str)]
    found: set[int] = set()
    for value in values:
        for match in _CWE_RE.finditer(value):
            found.add(int(match.group(1)))
    return sorted(found)


def _parse_references(metadata: dict[str, Any]) -> list[str]:
    raw = metadata.get("references")
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, str)]
    return []


def parse_semgrep_output(
    output: bytes | str | None,
    *,
    exit_code: int | None,
    timed_out: bool,
    target: TargetRef,
    scan_run_id: str,
    tool_version: str,
    source_root: str = "/src",
    created_at: datetime | None = None,
) -> ScanOutcome:
    if timed_out:
        return ScanOutcome.error("timeout", exit_code)
    if exit_code not in (0, 1):
        return ScanOutcome.error(f"semgrep_exit_code_{exit_code}", exit_code)
    if output is None:
        return ScanOutcome.error("missing_output", exit_code)
    try:
        text = output.decode("utf-8") if isinstance(output, bytes) else output
        payload = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ScanOutcome.error("invalid_output", exit_code)

    if not isinstance(payload, dict):
        return ScanOutcome.error("invalid_output", exit_code)
    results = payload.get("results")
    errors = payload.get("errors")
    if not isinstance(results, list) or not isinstance(errors, list):
        return ScanOutcome.error("invalid_output", exit_code)
    if errors:
        return ScanOutcome.error("semgrep_reported_errors", exit_code)

    findings: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            return ScanOutcome.error("invalid_output", exit_code)
        check_id = item.get("check_id")
        path = item.get("path")
        start = item.get("start")
        extra = item.get("extra")
        if (
            not isinstance(check_id, str)
            or not check_id
            or not isinstance(path, str)
            or not isinstance(start, dict)
            or not isinstance(extra, dict)
        ):
            return ScanOutcome.error("invalid_output", exit_code)
        line = start.get("line")
        col = start.get("col")
        if not isinstance(line, int) or line < 1:
            return ScanOutcome.error("invalid_output", exit_code)
        column = col if isinstance(col, int) and col >= 1 else 1
        metadata = extra.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        rel_path = _relative_path(path, source_root)
        severity = _SEVERITY.get(str(extra.get("severity", "")).upper(), "unknown")
        confidence = _CONFIDENCE.get(str(metadata.get("confidence", "")).lower(), "unknown")
        message = extra.get("message")
        description = sanitize_text(message if isinstance(message, str) else check_id)
        findings.append(
            build_finding(
                fingerprint=fingerprint_for(
                    rule_key=f"semgrep:{check_id}",
                    target_id=target.target_id,
                    location_key=f"{rel_path}:{line}",
                ),
                title=check_id,
                description=description,
                severity=severity,
                confidence=confidence,
                cwe=_parse_cwes(metadata),
                owasp=[],
                cvss=None,
                target=target,
                location={
                    "kind": "file",
                    "file_path": rel_path,
                    "line": line,
                    "column": column,
                },
                evidence={},
                remediation=None,
                references=_parse_references(metadata),
                sources=[
                    {
                        "tool": TOOL,
                        "tool_version": tool_version,
                        "rule_id": check_id,
                        "scan_run_id": scan_run_id,
                    }
                ],
                created_at=created_at,
            )
        )

    if exit_code == 0 and findings:
        return ScanOutcome.error("unexpected_findings_with_exit_0", exit_code)
    if exit_code == 1 and not findings:
        return ScanOutcome.error("no_findings_with_exit_1", exit_code)
    if findings:
        return ScanOutcome(
            run_status="completed",
            check_status="FAIL",
            reason=f"{len(findings)} finding(s)",
            exit_code=exit_code,
            findings=findings,
        )
    return ScanOutcome(
        run_status="completed", check_status="PASS", reason="no findings", exit_code=exit_code
    )
