"""Trivy filesystem JSON output parser and exit-code mapping.

Invocation uses ``--skip-db-update --skip-java-db-update --offline-scan`` with a
pre-fetched cache. Missing cache is handled before execution as NOT_ASSESSED.
Trivy exits 0 after a successful scan (with or without findings); any non-zero
exit, timeout, or unparseable output is ERROR.
"""

from __future__ import annotations

import json
import posixpath
import re
from datetime import datetime
from typing import Any

from appsec_platform.findings.schema import TargetRef, build_finding, fingerprint_for, sanitize_text
from appsec_platform.scanners.base import ScanOutcome

TOOL = "trivy"
_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "unknown",
}
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _relative_path(raw: str, source_root: str) -> str:
    prefix = source_root.rstrip("/") + "/"
    rel = raw[len(prefix) :] if raw.startswith(prefix) else raw
    rel = rel.replace("\\", "/").lstrip("/")
    normalized = posixpath.normpath(rel)
    return normalized if normalized not in ("", ".") else "."


def _parse_cwes(values: Any) -> list[int]:
    if not isinstance(values, list):
        return []
    found: set[int] = set()
    for value in values:
        if isinstance(value, str):
            for match in _CWE_RE.finditer(value):
                found.add(int(match.group(1)))
    return sorted(found)


def _parse_cvss(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    for source in raw.values():
        if not isinstance(source, dict):
            continue
        for key in ("V4Vector", "V3Vector", "V2Vector"):
            vector = source.get(key)
            score_key = key.replace("Vector", "Score")
            score = source.get(score_key)
            if isinstance(vector, str) and vector and isinstance(score, (int, float)):
                version = {"V4Vector": "4.0", "V3Vector": "3.x", "V2Vector": "2.0"}[key]
                return {
                    "version": version,
                    "vector": vector,
                    "base_score": max(0.0, min(10.0, float(score))),
                }
    return None


def parse_trivy_output(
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
    if exit_code != 0:
        return ScanOutcome.error(f"trivy_exit_code_{exit_code}", exit_code)
    if output is None:
        return ScanOutcome.error("missing_output", exit_code)
    try:
        text = output.decode("utf-8") if isinstance(output, bytes) else output
        payload = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ScanOutcome.error("invalid_output", exit_code)
    if not isinstance(payload, dict) or "SchemaVersion" not in payload:
        return ScanOutcome.error("invalid_output", exit_code)
    results = payload.get("Results")
    if results is None:
        results = []
    if not isinstance(results, list):
        return ScanOutcome.error("invalid_output", exit_code)

    findings: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            return ScanOutcome.error("invalid_output", exit_code)
        target_path = result.get("Target")
        if not isinstance(target_path, str) or not target_path:
            return ScanOutcome.error("invalid_output", exit_code)
        rel_target = _relative_path(target_path, source_root)
        ecosystem = str(result.get("Type") or "unknown").lower()
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            return ScanOutcome.error("invalid_output", exit_code)
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                return ScanOutcome.error("invalid_output", exit_code)
            vuln_id = vuln.get("VulnerabilityID")
            pkg = vuln.get("PkgName")
            installed = vuln.get("InstalledVersion")
            if (
                not isinstance(vuln_id, str)
                or not vuln_id
                or not isinstance(pkg, str)
                or not pkg
                or not isinstance(installed, str)
                or not installed
            ):
                return ScanOutcome.error("invalid_output", exit_code)
            fixed_raw = vuln.get("FixedVersion")
            fixed = fixed_raw if isinstance(fixed_raw, str) and fixed_raw else None
            severity = _SEVERITY.get(str(vuln.get("Severity", "")).upper(), "unknown")
            title_text = vuln.get("Title")
            description_text = vuln.get("Description")
            description: str = title_text if isinstance(title_text, str) and title_text else vuln_id
            if isinstance(description_text, str) and description_text:
                description = f"{description}. {description_text}"
            references: list[str] = []
            for ref in [vuln.get("PrimaryURL"), *(vuln.get("References") or [])]:
                if isinstance(ref, str) and ref not in references:
                    references.append(ref)
            remediation = (
                f"Upgrade {pkg} to {fixed} or later."
                if fixed
                else "No fixed version is available; mitigate or replace the dependency."
            )
            findings.append(
                build_finding(
                    fingerprint=fingerprint_for(
                        rule_key=f"trivy:{vuln_id}",
                        target_id=target.target_id,
                        location_key=f"{rel_target}:{pkg}@{installed}",
                    ),
                    title=f"{vuln_id} in {pkg}",
                    description=sanitize_text(description),
                    severity=severity,
                    confidence="unknown",
                    cwe=_parse_cwes(vuln.get("CweIDs")),
                    owasp=[],
                    cvss=_parse_cvss(vuln.get("CVSS")),
                    target=target,
                    location={
                        "kind": "dependency",
                        "file_path": rel_target,
                        "package": {
                            "ecosystem": ecosystem,
                            "name": pkg,
                            "version": installed,
                            "fixed_version": fixed,
                        },
                    },
                    evidence={},
                    remediation=remediation,
                    references=references,
                    sources=[
                        {
                            "tool": TOOL,
                            "tool_version": tool_version,
                            "rule_id": vuln_id,
                            "scan_run_id": scan_run_id,
                        }
                    ],
                    created_at=created_at,
                )
            )

    if findings:
        return ScanOutcome(
            run_status="completed",
            check_status="FAIL",
            reason=f"{len(findings)} vulnerability finding(s)",
            exit_code=exit_code,
            findings=findings,
        )
    return ScanOutcome(
        run_status="completed",
        check_status="PASS",
        reason="no vulnerable packages found",
        exit_code=exit_code,
    )
