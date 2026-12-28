"""Collect report data from the database and build the shared report model."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from appsec_platform.api.serializers import check_to_dict, finding_to_dict, job_to_dict, run_to_dict
from appsec_platform.db.models import AuditEvent, CheckResult, Finding, Job, ScanRun
from appsec_platform.findings.aliases import RuleAliases
from appsec_platform.findings.dedup import dedupe_findings
from appsec_platform.findings.owasp import OwaspMap
from appsec_platform.findings.redact import Redactor
from appsec_platform.findings.schema import valid_references
from appsec_platform.reports.model import (
    AuditCount,
    CheckView,
    EvidenceView,
    FindingView,
    OwaspCount,
    ReportContext,
    RunView,
    SourceView,
)

_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
_EVIDENCE_LABELS = (
    ("request_redacted", "Request (redacted)"),
    ("response_redacted", "Response (redacted)"),
    ("notes", "Notes"),
)
_LIMITATIONS = (
    "ZAP runs in baseline/passive mode only; active scanning is not implemented.",
    "Nuclei runs only reviewed templates listed in rules/nuclei/allowlist.yaml "
    "(sha256-pinned, http only, Interactsh disabled); community templates are not loaded.",
    "The BOLA check is specific to crAPI's vehicle-location read on target lab-crapi; "
    "missing credentials yield NOT_ASSESSED, never PASS.",
    "Semgrep and Trivy scan the uploaded source archive; they do not inspect running "
    "targets. Dynamic scanners use an allowlist-derived start URL and the egress proxy.",
    "Evidence is redacted and capped before storage (config/redaction.yaml); this "
    "report renders only the stored redacted evidence.",
    "Findings are deduplicated by fingerprint/aliases; rules or CWEs not present in "
    "policy/owasp_map.yaml are shown as Unmapped.",
    "The PDF is generated from the same sanitised report model with ReportLab "
    "(no browser, HTML engine or network fetch).",
    "Lab targets are deliberately vulnerable local OWASP Juice Shop and crAPI "
    "instances; results are not production risk ratings.",
)


def _iso_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _location_text(location: Mapping[str, Any]) -> str:
    kind = str(location.get("kind", "unknown"))
    if kind == "endpoint":
        method = str(location.get("method", "GET"))
        url = str(location.get("url", ""))
        parameter = location.get("parameter")
        base = f"{method} {url}"
        return (
            f"{base} (parameter: {parameter})" if isinstance(parameter, str) and parameter else base
        )
    if kind == "file":
        path = str(location.get("file_path", ""))
        line = location.get("line")
        column = location.get("column")
        text = f"{path}:{line}" if line is not None else path
        if column is not None:
            text = f"{text}:{column}"
        return text
    if kind == "dependency":
        package = location.get("package")
        pkg: Mapping[str, Any] = package if isinstance(package, Mapping) else {}
        fixed = pkg.get("fixed_version")
        text = (
            f"{location.get('file_path', '')} - {pkg.get('ecosystem', '')} "
            f"{pkg.get('name', '')}@{pkg.get('version', '')}"
        )
        return f"{text} (fixed: {fixed})" if isinstance(fixed, str) and fixed else text
    if kind == "url":
        return str(location.get("url", ""))
    return kind


def build_report_context(
    *,
    job: Mapping[str, Any],
    runs: Sequence[Mapping[str, Any]],
    checks: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
    audit_events: Sequence[Mapping[str, Any]],
    aliases: RuleAliases,
    owasp_map: OwaspMap,
    redactor: Redactor,
    generated_at: str | None = None,
) -> ReportContext:
    """Deduplicate/map findings and shape every report view.

    All free text is passed through the configured ``Redactor`` here, in
    addition to the template/PDF escaping in the renderers.
    """
    redact = redactor.redact_text

    runs_sorted = sorted(
        runs, key=lambda row: (str(row.get("scanner", "")), str(row.get("id", "")))
    )
    run_by_id = {str(row.get("id")): row for row in runs_sorted}
    run_views = tuple(
        RunView(
            scanner=redact(str(row.get("scanner", ""))),
            profile=redact(str(row.get("profile", ""))),
            status=redact(str(row.get("status", ""))),
            exit_code=row.get("exit_code") if isinstance(row.get("exit_code"), int) else None,
            reason=redact(str(row["reason"])) if isinstance(row.get("reason"), str) else None,
            tool_version=(
                redact(str(row["tool_version"]))
                if isinstance(row.get("tool_version"), str)
                else None
            ),
            image_ref=redact(str(row["image_ref"]))
            if isinstance(row.get("image_ref"), str)
            else None,
            started_at=str(row["started_at"]) if row.get("started_at") else None,
            finished_at=str(row["finished_at"]) if row.get("finished_at") else None,
        )
        for row in runs_sorted
    )

    checks_sorted = sorted(
        checks, key=lambda row: (str(row.get("check_key", "")), str(row.get("id", "")))
    )
    check_views: list[CheckView] = []
    for row in checks_sorted:
        run = run_by_id.get(str(row.get("run_id")))
        timestamp = None
        if run is not None:
            timestamp = run.get("finished_at") or run.get("started_at")
        if not timestamp:
            timestamp = job.get("finished_at") or job.get("created_at")
        exit_code = run.get("exit_code") if run is not None else None
        check_views.append(
            CheckView(
                check_key=redact(str(row.get("check_key", ""))),
                scanner=redact(str(run.get("scanner", ""))) if run is not None else "",
                status=redact(str(row.get("status", ""))),
                reason=redact(str(row["reason"])) if isinstance(row.get("reason"), str) else None,
                exit_code=exit_code if isinstance(exit_code, int) else None,
                timestamp=str(timestamp) if timestamp else None,
            )
        )

    merged = dedupe_findings(
        findings,
        aliases=aliases,
        owasp_map=owasp_map,
        cap_text=redactor.redact_text,
    )
    finding_views: list[FindingView] = []
    for finding in merged:
        raw_target: Mapping[str, Any] = finding.get("target") or {}
        raw_location: Mapping[str, Any] = finding.get("location") or {}
        evidence_items: list[EvidenceView] = []
        evidence: Mapping[str, Any] = finding.get("evidence") or {}
        for key, label in _EVIDENCE_LABELS:
            value = evidence.get(key)
            if isinstance(value, str) and value:
                evidence_items.append(EvidenceView(label=label, text=redact(value)))
        references = tuple(
            redact(ref) for ref in valid_references(list(finding.get("references") or []))
        )
        sources = tuple(
            SourceView(
                tool=redact(str(source.get("tool", ""))),
                tool_version=redact(str(source.get("tool_version", ""))),
                rule_id=redact(str(source.get("rule_id", ""))),
                scan_run_id=redact(str(source.get("scan_run_id", ""))),
            )
            for source in finding.get("sources") or []
            if isinstance(source, Mapping)
        )
        owasp_entries = tuple(
            {
                "framework": redact(str(item.get("framework", ""))),
                "id": redact(str(item.get("id", ""))),
                "name": redact(str(item.get("name", ""))),
            }
            for item in finding.get("owasp") or []
            if isinstance(item, Mapping)
        )
        finding_views.append(
            FindingView(
                id=redact(str(finding.get("id", ""))),
                fingerprint=redact(str(finding.get("fingerprint", ""))),
                title=redact(str(finding.get("title", ""))),
                description=redact(str(finding.get("description", ""))),
                severity=redact(str(finding.get("severity", "unknown"))),
                confidence=redact(str(finding.get("confidence", "unknown"))),
                cwe=tuple(int(cwe) for cwe in (finding.get("cwe") or [])),
                owasp=owasp_entries,
                target_id=redact(str(raw_target.get("target_id", ""))),
                location_kind=redact(str(raw_location.get("kind", ""))),
                location_text=redact(_location_text(raw_location)),
                evidence=tuple(evidence_items),
                remediation=(
                    redact(str(finding["remediation"]))
                    if isinstance(finding.get("remediation"), str)
                    else None
                ),
                references=references,
                sources=sources,
            )
        )

    severity_counter = Counter(view.severity for view in finding_views)
    severity_counts = tuple(
        (severity, severity_counter.get(severity, 0)) for severity in _SEVERITIES
    )
    owasp_counter: Counter[tuple[str, str, str]] = Counter()
    unmapped_count = 0
    for view in finding_views:
        if not view.owasp:
            unmapped_count += 1
            continue
        for item in view.owasp:
            owasp_counter[(item["framework"], item["id"], item["name"])] += 1
    owasp_counts = tuple(
        OwaspCount(framework=framework, id=category_id, name=name, count=count)
        for (framework, category_id, name), count in sorted(
            owasp_counter.items(), key=lambda item: (item[0][0], item[0][1], item[0][2])
        )
    )

    audit_counter: Counter[tuple[str, str, str]] = Counter()
    for event in audit_events:
        event_type = str(event.get("event_type", ""))
        # Downloading the report must not change the report's own scope summary.
        if event_type == "report.requested":
            continue
        audit_key = (
            event_type,
            str(event.get("decision") or ""),
            str(event.get("reason") or ""),
        )
        audit_counter[audit_key] += 1
    scope_summary = tuple(
        AuditCount(event_type=event_type, decision=decision, reason=reason, count=count)
        for (event_type, decision, reason), count in sorted(audit_counter.items())
    )

    job_scanners = job.get("scanners") or []
    return ReportContext(
        job_id=redact(str(job.get("id", ""))),
        target_id=redact(str(job.get("target_id", ""))),
        job_status=redact(str(job.get("status", ""))),
        scanners=tuple(redact(str(scanner)) for scanner in job_scanners),
        job_created_at=str(job["created_at"]) if job.get("created_at") else None,
        job_started_at=str(job["started_at"]) if job.get("started_at") else None,
        job_finished_at=str(job["finished_at"]) if job.get("finished_at") else None,
        generated_at=generated_at or _iso_now(),
        runs=run_views,
        checks=tuple(check_views),
        not_run=tuple(view for view in check_views if view.did_not_run),
        findings=tuple(finding_views),
        raw_finding_count=len(findings),
        severity_counts=severity_counts,
        owasp_counts=owasp_counts,
        unmapped_count=unmapped_count,
        scope_summary=scope_summary,
        limitations=_LIMITATIONS,
    )


def collect_report(
    session: Session,
    job: Job,
    *,
    aliases: RuleAliases,
    owasp_map: OwaspMap,
    redactor: Redactor,
    generated_at: str | None = None,
) -> ReportContext:
    """Load job state from PostgreSQL and build the report model."""
    runs = (
        session.execute(
            select(ScanRun)
            .where(ScanRun.job_id == job.id)
            .order_by(ScanRun.scanner.asc(), ScanRun.id.asc())
        )
        .scalars()
        .all()
    )
    checks = (
        session.execute(
            select(CheckResult)
            .where(CheckResult.job_id == job.id)
            .order_by(CheckResult.check_key.asc(), CheckResult.id.asc())
        )
        .scalars()
        .all()
    )
    finding_rows = (
        session.execute(
            select(Finding)
            .where(Finding.job_id == job.id)
            .order_by(Finding.created_at.asc(), Finding.id.asc())
        )
        .scalars()
        .all()
    )
    audit_rows = (
        session.execute(
            select(AuditEvent)
            .where(AuditEvent.details["job_id"].astext == str(job.id))
            .order_by(AuditEvent.seq.asc())
        )
        .scalars()
        .all()
    )
    return build_report_context(
        job=job_to_dict(job),
        runs=[run_to_dict(row) for row in runs],
        checks=[check_to_dict(row) for row in checks],
        findings=[finding_to_dict(row) for row in finding_rows],
        audit_events=[
            {"event_type": row.event_type, "decision": row.decision, "reason": row.reason}
            for row in audit_rows
        ],
        aliases=aliases,
        owasp_map=owasp_map,
        redactor=redactor,
        generated_at=generated_at,
    )


__all__ = ["build_report_context", "collect_report"]
