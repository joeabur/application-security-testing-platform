"""OWASP ZAP baseline (passive) JSON report parser.

Invocation uses ``zap-baseline.py`` (spider + passive scanning only, no active
attack rules) through the egress proxy. Exit codes from the ZAP baseline script:

- 0: no alerts (PASS)
- 1: at least one FAIL-level alert
- 2: at least one WARN-level alert and no FAIL-level alerts
- 3: any other failure

A timeout, exit code other than 0/1/2, missing report, unparseable report or a
report whose alerts contradict the exit code is ERROR, never PASS. When exit 3
is caused by ZAP not being able to reach the configured egress proxy (observed
as "Connect to <proxy> ... failed" or "your proxy chain may be wrong" in the
baseline stdout), the run is NOT_ASSESSED (proxy_unavailable) instead.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from appsec_platform.findings.redact import Redactor
from appsec_platform.findings.schema import TargetRef, build_finding, fingerprint_for, sanitize_text
from appsec_platform.scanners.base import ScanOutcome

TOOL = "zap"
_SEVERITY = {"0": "info", "1": "low", "2": "medium", "3": "high"}
_CONFIDENCE = {"1": "low", "2": "medium", "3": "high", "4": "high"}
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")

# Raw ZAP evidence is bounded here only to cap work; the redaction config
# (max_evidence_bytes) owns the final cap and its truncation marker.
_EVIDENCE_SOURCE_MAX_CHARS = 100_000
_URL_RE = re.compile(r"https?://[^\s<>\"']+")


def _plain_text(value: Any, *, max_length: int = 4000) -> str:
    if not isinstance(value, str):
        return ""
    without_tags = _TAG_RE.sub(" ", value)
    text = html.unescape(without_tags)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\s*\n\s*", "\n", text).strip()
    return sanitize_text(text, max_length=max_length)


def _code(value: Any) -> str:
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value.strip()
    return ""


def _parse_cwe(raw: Any) -> list[int]:
    text = _code(raw)
    if not text:
        return []
    if text.isdigit():
        number = int(text)
        return [number] if number > 0 else []
    return sorted({int(match.group(1)) for match in _CWE_RE.finditer(text)})


def _parse_references(raw: Any) -> list[str]:
    if isinstance(raw, list):
        parts = [item for item in raw if isinstance(item, str)]
    elif isinstance(raw, str):
        parts = [raw]
    else:
        return []
    urls: list[str] = []
    for part in parts:
        urls.extend(match.group(0).rstrip(".,;)") for match in _URL_RE.finditer(part))
    return urls


def _location_url(raw: str) -> str | None:
    if not isinstance(raw, str):
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    path = parts.path or "/"
    # Query strings may carry tokens/identifiers; never store them in location.
    return f"{parts.scheme}://{parts.netloc}{path}"


def _proxy_unavailable(stdout: str, proxy_url: str) -> bool:
    if "Job spider failed to access URL" not in stdout:
        return False
    if "your proxy chain may be wrong" in stdout:
        return True
    return bool(proxy_url) and f"Connect to {proxy_url}" in stdout


def parse_zap_output(
    output: bytes | str | None,
    *,
    exit_code: int | None,
    timed_out: bool,
    target: TargetRef,
    scan_run_id: str,
    tool_version: str,
    redactor: Redactor,
    stdout: str = "",
    proxy_url: str = "",
    created_at: datetime | None = None,
) -> ScanOutcome:
    if timed_out:
        return ScanOutcome.error("timeout", exit_code)
    if exit_code == 3 and output is None and _proxy_unavailable(stdout, proxy_url):
        return ScanOutcome.not_assessed("proxy_unavailable")
    if exit_code not in (0, 1, 2):
        return ScanOutcome.error(f"zap_exit_code_{exit_code}", exit_code)
    if output is None:
        return ScanOutcome.error("missing_output", exit_code)
    try:
        text = output.decode("utf-8") if isinstance(output, bytes) else output
        payload = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ScanOutcome.error("invalid_output", exit_code)
    if not isinstance(payload, dict):
        return ScanOutcome.error("invalid_output", exit_code)
    sites = payload.get("site")
    if not isinstance(sites, list) or not sites:
        return ScanOutcome.error("invalid_output", exit_code)

    findings: list[dict[str, Any]] = []
    for site in sites:
        if not isinstance(site, dict):
            return ScanOutcome.error("invalid_output", exit_code)
        alerts = site.get("alerts")
        if not isinstance(alerts, list):
            return ScanOutcome.error("invalid_output", exit_code)
        for alert in alerts:
            if not isinstance(alert, dict):
                return ScanOutcome.error("invalid_output", exit_code)
            plugin_id = _code(alert.get("pluginid"))
            title_raw = alert.get("alert") or alert.get("name")
            if not plugin_id or not isinstance(title_raw, str) or not title_raw:
                return ScanOutcome.error("invalid_output", exit_code)
            instances = alert.get("instances")
            if not isinstance(instances, list) or not instances:
                return ScanOutcome.error("invalid_output", exit_code)
            severity = _SEVERITY.get(_code(alert.get("riskcode")), "unknown")
            confidence = _CONFIDENCE.get(_code(alert.get("confidence")), "unknown")
            cwe = _parse_cwe(alert.get("cweid"))
            title = redactor.redact_text(_plain_text(title_raw, max_length=300))
            description = redactor.redact_text(_plain_text(alert.get("desc")))
            remediation_raw = _plain_text(alert.get("solution"))
            remediation = redactor.redact_text(remediation_raw) if remediation_raw else None
            references = [
                redactor.redact_text(ref) for ref in _parse_references(alert.get("reference"))
            ]
            alert_other = _plain_text(alert.get("otherinfo"))

            for instance in instances:
                if not isinstance(instance, dict):
                    return ScanOutcome.error("invalid_output", exit_code)
                url = _location_url(instance.get("uri", ""))
                if url is None:
                    return ScanOutcome.error("invalid_output", exit_code)
                method_raw = instance.get("method")
                method = method_raw.upper() if isinstance(method_raw, str) and method_raw else "GET"
                if not method.isalpha():
                    return ScanOutcome.error("invalid_output", exit_code)
                parameter_raw = instance.get("param")
                parameter = (
                    parameter_raw.strip()
                    if isinstance(parameter_raw, str) and parameter_raw.strip()
                    else None
                )
                notes_parts: list[str] = []
                for label, raw_value in (
                    ("evidence", instance.get("evidence")),
                    ("otherinfo", instance.get("otherinfo")),
                    ("attack", instance.get("attack")),
                ):
                    rendered = _plain_text(raw_value, max_length=_EVIDENCE_SOURCE_MAX_CHARS)
                    if rendered:
                        notes_parts.append(f"{label}: {rendered}")
                if alert_other and not notes_parts:
                    notes_parts.append(f"otherinfo: {alert_other}")
                notes = "\n".join(notes_parts)
                evidence = redactor.redact_evidence({"notes": notes} if notes else {})
                location: dict[str, Any] = {"kind": "endpoint", "url": url, "method": method}
                if parameter is not None:
                    location["parameter"] = parameter
                path = urlsplit(url).path or "/"
                findings.append(
                    build_finding(
                        fingerprint=fingerprint_for(
                            rule_key=f"zap:{plugin_id}",
                            target_id=target.target_id,
                            location_key=f"{method} {path}",
                            parameter=parameter,
                        ),
                        title=title,
                        description=description or title,
                        severity=severity,
                        confidence=confidence,
                        cwe=cwe,
                        owasp=[],
                        cvss=None,
                        target=target,
                        location=location,
                        evidence=evidence,
                        remediation=remediation,
                        references=references,
                        sources=[
                            {
                                "tool": TOOL,
                                "tool_version": tool_version,
                                "rule_id": plugin_id,
                                "scan_run_id": scan_run_id,
                            }
                        ],
                        created_at=created_at,
                    )
                )

    if findings:
        # ZAP baseline exits 0 when only informational alerts were recorded;
        # any WARN/FAIL alert with exit 0 is a contradiction and therefore ERROR.
        if exit_code == 0 and any(finding["severity"] != "info" for finding in findings):
            return ScanOutcome.error("zap_exit_code_mismatch", exit_code)
        return ScanOutcome(
            run_status="completed",
            check_status="FAIL",
            reason=f"{len(findings)} finding(s)",
            exit_code=exit_code,
            findings=findings,
        )
    if exit_code in (1, 2):
        return ScanOutcome.error(f"no_alerts_with_exit_{exit_code}", exit_code)
    return ScanOutcome(
        run_status="completed", check_status="PASS", reason="no alerts", exit_code=exit_code
    )
