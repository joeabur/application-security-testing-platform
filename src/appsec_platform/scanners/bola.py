"""Host-side parser/builder for the crAPI BOLA checker result.

The stdlib-only checker (``bola_crapi.py``) runs in a hardened container and
writes a small structured JSON result. This module validates that result,
turns a ``fail`` outcome into a finding whose evidence is redacted and capped,
and maps every other outcome to PASS / ERROR / NOT_ASSESSED (never PASS on
missing config, timeouts or malformed output).
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from appsec_platform.findings.redact import Redactor
from appsec_platform.findings.schema import TargetRef, build_finding, fingerprint_for, sanitize_text
from appsec_platform.scanners.base import ScanOutcome
from appsec_platform.scanners.bola_config import BolaCheckConfig

TOOL = "bola"
_OBJECT_PLACEHOLDER = "{object_id}"
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# The checker masks ids to at most 8 leading characters plus an ellipsis (or
# just the ellipsis for short ids); anything else is treated as malformed.
_MASKED_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{0,8}…$")
_OUTCOMES = frozenset({"pass", "fail", "error", "not_assessed"})
_REFERENCES = [
    "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
    "https://cwe.mitre.org/data/definitions/639.html",
]
_REMEDIATION = (
    "Enforce object-level authorization on the server: derive the object owner from the "
    "authenticated principal and reject requests for objects the principal does not own "
    "(return 403 or 404). Add regression tests for cross-user object access."
)


def _response_evidence(fields: list[str], check: BolaCheckConfig, masked_id: str) -> str:
    body: dict[str, Any] = {}
    for field in fields[:50]:
        if field == check.response_object_id_field:
            body[field] = masked_id
        elif field.lower() in ("email", "owner_email"):
            body[field] = "[REDACTED_EMAIL]"
        elif field == "vehicleLocation":
            body[field] = {"latitude": "[REDACTED]", "longitude": "[REDACTED]"}
        else:
            body[field] = "[REDACTED]"
    rendered = json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False)
    return f"HTTP/1.1 200 OK\nContent-Type: application/json\n\n{rendered}"


def parse_bola_output(
    output: bytes | str | None,
    *,
    exit_code: int | None,
    timed_out: bool,
    target: TargetRef,
    scan_run_id: str,
    tool_version: str,
    redactor: Redactor,
    check: BolaCheckConfig,
    target_base_url: str,
    created_at: datetime | None = None,
) -> ScanOutcome:
    if timed_out:
        return ScanOutcome.error("timeout", exit_code)
    if exit_code != 0:
        return ScanOutcome.error(f"bola_exit_code_{exit_code}", exit_code)
    if output is None:
        return ScanOutcome.error("missing_output", exit_code)
    try:
        text = output.decode("utf-8") if isinstance(output, bytes) else output
        payload = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ScanOutcome.error("invalid_output", exit_code)
    if not isinstance(payload, dict):
        return ScanOutcome.error("invalid_output", exit_code)
    outcome = payload.get("outcome")
    reason = payload.get("reason")
    if outcome not in _OUTCOMES or not isinstance(reason, str) or not reason:
        return ScanOutcome.error("invalid_output", exit_code)
    detail = payload.get("detail")
    full_reason = reason if not isinstance(detail, str) or not detail else f"{reason}: {detail}"
    full_reason = sanitize_text(full_reason, max_length=300)

    if outcome == "not_assessed":
        return ScanOutcome.not_assessed(full_reason)
    if outcome == "error":
        return ScanOutcome.error(full_reason, exit_code)
    if outcome == "pass":
        return ScanOutcome(
            run_status="completed",
            check_status="PASS",
            reason=full_reason,
            exit_code=exit_code,
        )

    # outcome == "fail": require proof that the attacker received the owner's object.
    masked_id = payload.get("object_id_masked")
    response_masked_id = payload.get("response_object_id_masked")
    if (
        not isinstance(masked_id, str)
        or not _MASKED_ID_RE.match(masked_id)
        or not isinstance(response_masked_id, str)
        or response_masked_id != masked_id
        or payload.get("status_code") != 200
    ):
        return ScanOutcome.error("invalid_output", exit_code)
    raw_fields = payload.get("response_fields")
    if not isinstance(raw_fields, list):
        return ScanOutcome.error("invalid_output", exit_code)
    fields = [
        field for field in raw_fields if isinstance(field, str) and _FIELD_NAME_RE.match(field)
    ]
    if check.response_object_id_field not in fields:
        return ScanOutcome.error("invalid_output", exit_code)

    base = target_base_url.rstrip("/")
    endpoint_path = check.object_read_endpoint.replace(_OBJECT_PLACEHOLDER, masked_id)
    evidence = redactor.redact_evidence(
        {
            "request_redacted": (
                f"GET {endpoint_path} HTTP/1.1\n"
                f"Host: {urlsplit(base).netloc}\n"
                "Accept: application/json\n"
                "Authorization: [REDACTED]\n"
            ),
            "response_redacted": _response_evidence(fields, check, masked_id),
            "notes": (
                f"rule: bola:{check.rule_id}; attacker token read an object owned by the "
                f"owner user; object identifiers masked to the first 8 characters + '…'; "
                f"object id: {masked_id}; response object id: {response_masked_id}"
            ),
        }
    )
    finding = build_finding(
        fingerprint=fingerprint_for(
            rule_key=f"bola:{check.rule_id}",
            target_id=target.target_id,
            location_key=f"GET {check.object_read_endpoint}",
            parameter=None,
        ),
        title=check.name,
        description=(
            f"Using the attacker user's token, GET {endpoint_path} returned HTTP 200 with "
            f"the owner user's object (masked object id {masked_id}). The response object "
            "identifier matches the owner's object, so another user can read the object."
        ),
        severity="high",
        confidence="high",
        cwe=[639],
        owasp=[],
        cvss=None,
        target=target,
        location={"kind": "endpoint", "url": f"{base}{endpoint_path}", "method": "GET"},
        evidence=evidence,
        remediation=_REMEDIATION,
        references=list(_REFERENCES),
        sources=[
            {
                "tool": TOOL,
                "tool_version": tool_version,
                "rule_id": check.rule_id,
                "scan_run_id": scan_run_id,
            }
        ],
        created_at=created_at,
    )
    return ScanOutcome(
        run_status="completed",
        check_status="FAIL",
        reason="1 finding(s)",
        exit_code=exit_code,
        findings=[finding],
    )


__all__ = ["TOOL", "parse_bola_output"]
