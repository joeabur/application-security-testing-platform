"""Nuclei template allowlist builder and JSONL output parser.

Runtime invocation (see ``jobs/docker.py``):

- only templates listed in ``rules/nuclei/allowlist.yaml`` are mounted and
  passed via ``-t``; each listed file's sha256 and template id are verified and
  only ``http`` protocol templates are accepted;
- ``-ni`` disables Interactsh callbacks, ``-duc`` disables update checks,
  ``-dr`` disables redirects, and all traffic goes through the egress proxy.

Exit codes / output handling:

- exit 0 with empty output file: no template matched (PASS);
- exit 0 with JSONL findings: FAIL;
- exit 0 with missing output file, non-zero exit, timeout, unparseable JSONL
  or malformed finding object: ERROR;
- non-zero exit whose output shows the proxy is unreachable (Nuclei reports
  ``all proxies are dead``): NOT_ASSESSED (proxy_unavailable).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from appsec_platform.findings.redact import Redactor
from appsec_platform.findings.schema import TargetRef, build_finding, fingerprint_for, sanitize_text
from appsec_platform.scanners.base import ScanOutcome

TOOL = "nuclei"
_SEVERITY = {
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
    "unknown": "unknown",
}
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_TEMPLATE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PROTOCOLS = frozenset(
    {"http", "dns", "tcp", "ssl", "websocket", "whois", "code", "headless", "file", "javascript"}
)
_REQUEST_LINE_RE = re.compile(r"^([A-Z]+)\s+\S+\s+HTTP/\d(?:\.\d)?$")


class NucleiAllowlistError(ValueError):
    """Raised when the reviewed template allowlist or a listed file is invalid."""


class NucleiTemplateEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    file: str
    sha256: str
    reviewed: str = Field(min_length=1)
    reason: str = Field(min_length=1)

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _TEMPLATE_ID_RE.match(value):
            raise ValueError("invalid template id")
        return value

    @field_validator("file")
    @classmethod
    def _file(cls, value: str) -> str:
        if not _FILENAME_RE.match(value) or ".." in value:
            raise ValueError("template file must be a plain file name in the allowlist directory")
        return value

    @field_validator("sha256")
    @classmethod
    def _sha(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return value


class NucleiAllowlist(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    templates: list[NucleiTemplateEntry] = Field(min_length=1)

    @field_validator("templates")
    @classmethod
    def _unique(cls, value: list[NucleiTemplateEntry]) -> list[NucleiTemplateEntry]:
        ids = [entry.id for entry in value]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate template ids in allowlist")
        files = [entry.file for entry in value]
        if len(files) != len(set(files)):
            raise ValueError("duplicate template files in allowlist")
        return value


@dataclass(frozen=True)
class AllowedNucleiTemplate:
    id: str
    path: Path
    sha256: str


def resolve_nuclei_templates(allowlist_path: str | Path) -> list[AllowedNucleiTemplate]:
    """Validate the allowlist and every listed template; never falls back to a directory scan."""
    path = Path(allowlist_path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        allowlist = NucleiAllowlist.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise NucleiAllowlistError(f"invalid nuclei template allowlist: {exc}") from exc

    directory = path.resolve().parent
    resolved: list[AllowedNucleiTemplate] = []
    for entry in allowlist.templates:
        template_path = (directory / entry.file).resolve()
        if template_path.parent != directory:
            raise NucleiAllowlistError(f"template {entry.id} escapes the templates directory")
        try:
            content = template_path.read_bytes()
        except OSError as exc:
            raise NucleiAllowlistError(f"template {entry.id} is missing") from exc
        digest = hashlib.sha256(content).hexdigest()
        if digest != entry.sha256:
            raise NucleiAllowlistError(f"template {entry.id} sha256 mismatch")
        try:
            document = yaml.safe_load(content.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise NucleiAllowlistError(f"template {entry.id} is not valid YAML") from exc
        if not isinstance(document, dict):
            raise NucleiAllowlistError(f"template {entry.id} must be a YAML mapping")
        if document.get("id") != entry.id:
            raise NucleiAllowlistError(f"template {entry.id} id does not match file content")
        protocols = _PROTOCOLS.intersection(document.keys())
        if protocols != {"http"}:
            raise NucleiAllowlistError(
                f"template {entry.id} must use the http protocol only (found {sorted(protocols)})"
            )
        if "{{interactsh" in content.decode("utf-8").lower():
            raise NucleiAllowlistError(f"template {entry.id} references interactsh callbacks")
        resolved.append(AllowedNucleiTemplate(id=entry.id, path=template_path, sha256=digest))
    return resolved


def _location_url(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    path = parts.path or "/"
    # Query strings may carry tokens; keep scheme/host/path only.
    return f"{parts.scheme}://{parts.netloc}{path}"


def _request_method(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        return "GET"
    first_line = raw.splitlines()[0].strip()
    match = _REQUEST_LINE_RE.match(first_line)
    if match:
        return match.group(1)
    return "GET"


def _parse_cwes(classification: dict[str, Any]) -> list[int]:
    raw = classification.get("cwe-id")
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


def _parse_cvss(classification: dict[str, Any]) -> dict[str, Any] | None:
    vector = classification.get("cvss-metrics")
    score = classification.get("cvss-score")
    if not isinstance(vector, str) or not vector.startswith("CVSS:"):
        return None
    if not isinstance(score, (int, float)):
        return None
    version = vector.split(":", 1)[1].split("/", 1)[0] or "unknown"
    return {
        "version": version,
        "vector": vector,
        "base_score": max(0.0, min(10.0, float(score))),
    }


def _parse_references(info: dict[str, Any]) -> list[str]:
    raw = info.get("reference")
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, str)]
    return []


def _proxy_unavailable(stdout: str) -> bool:
    return "all proxies are dead" in stdout


def parse_nuclei_output(
    output: bytes | str | None,
    *,
    exit_code: int | None,
    timed_out: bool,
    target: TargetRef,
    scan_run_id: str,
    tool_version: str,
    redactor: Redactor,
    stdout: str = "",
    created_at: datetime | None = None,
) -> ScanOutcome:
    if timed_out:
        return ScanOutcome.error("timeout", exit_code)
    if exit_code != 0:
        if _proxy_unavailable(stdout):
            return ScanOutcome.not_assessed("proxy_unavailable")
        return ScanOutcome.error(f"nuclei_exit_code_{exit_code}", exit_code)
    if output is None:
        return ScanOutcome.error("missing_output", exit_code)
    try:
        text = output.decode("utf-8") if isinstance(output, bytes) else output
    except UnicodeDecodeError:
        return ScanOutcome.error("invalid_output", exit_code)

    lines = [line for line in text.splitlines() if line.strip()]
    findings: list[dict[str, Any]] = []
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            return ScanOutcome.error("invalid_output", exit_code)
        if not isinstance(item, dict):
            return ScanOutcome.error("invalid_output", exit_code)
        template_id = item.get("template-id")
        info = item.get("info")
        if not isinstance(template_id, str) or not template_id or not isinstance(info, dict):
            return ScanOutcome.error("invalid_output", exit_code)
        matched = item.get("matched-at") or item.get("url")
        url = _location_url(matched)
        if url is None:
            return ScanOutcome.error("invalid_output", exit_code)
        method = _request_method(item.get("request"))
        path = urlsplit(url).path or "/"
        severity = _SEVERITY.get(str(info.get("severity", "")).lower(), "unknown")
        classification = info.get("classification")
        if not isinstance(classification, dict):
            classification = {}
        raw_name = info.get("name")
        title_source = raw_name if isinstance(raw_name, str) and raw_name else template_id
        title = redactor.redact_text(sanitize_text(title_source, max_length=300))
        raw_description = info.get("description")
        description_source = (
            raw_description
            if isinstance(raw_description, str) and raw_description.strip()
            else title_source
        )
        description = redactor.redact_text(sanitize_text(description_source))
        raw_remediation = info.get("remediation")
        remediation = (
            redactor.redact_text(sanitize_text(raw_remediation))
            if isinstance(raw_remediation, str) and raw_remediation.strip()
            else None
        )

        notes_parts: list[str] = [f"template: {template_id}"]
        matcher_name = item.get("matcher-name")
        if isinstance(matcher_name, str) and matcher_name:
            notes_parts.append(f"matcher: {matcher_name}")
        tags = info.get("tags")
        if isinstance(tags, list) and all(isinstance(tag, str) for tag in tags) and tags:
            notes_parts.append(f"tags: {', '.join(tags)}")
        extracted = item.get("extracted-results")
        if isinstance(extracted, list) and extracted:
            rendered = ", ".join(str(value) for value in extracted[:10])
            notes_parts.append(f"extracted: {rendered}")
        evidence: dict[str, Any] = {"notes": "\n".join(notes_parts)}
        request_raw = item.get("request")
        if isinstance(request_raw, str) and request_raw:
            evidence["request_redacted"] = request_raw
        response_raw = item.get("response")
        if isinstance(response_raw, str) and response_raw:
            evidence["response_redacted"] = response_raw
        redacted_evidence = redactor.redact_evidence(evidence)

        findings.append(
            build_finding(
                fingerprint=fingerprint_for(
                    rule_key=f"nuclei:{template_id}",
                    target_id=target.target_id,
                    location_key=f"{method} {path}",
                    parameter=None,
                ),
                title=title,
                description=description,
                severity=severity,
                confidence="unknown",
                cwe=_parse_cwes(classification),
                owasp=[],
                cvss=_parse_cvss(classification),
                target=target,
                location={"kind": "endpoint", "url": url, "method": method},
                evidence=redacted_evidence,
                remediation=remediation,
                references=_parse_references(info),
                sources=[
                    {
                        "tool": TOOL,
                        "tool_version": tool_version,
                        "rule_id": template_id,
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
            reason=f"{len(findings)} finding(s)",
            exit_code=exit_code,
            findings=findings,
        )
    return ScanOutcome(
        run_status="completed", check_status="PASS", reason="no findings", exit_code=exit_code
    )


__all__ = [
    "AllowedNucleiTemplate",
    "NucleiAllowlist",
    "NucleiAllowlistError",
    "NucleiTemplateEntry",
    "parse_nuclei_output",
    "resolve_nuclei_templates",
]
