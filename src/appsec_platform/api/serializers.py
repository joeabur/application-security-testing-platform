"""JSON serialisation helpers for API responses."""

from __future__ import annotations

from typing import Any

from appsec_platform.api.schemas import iso
from appsec_platform.db.models import CheckResult, Finding, Job, ScanRun
from appsec_platform.findings.schema import SCHEMA_VERSION


def job_to_dict(job: Job) -> dict[str, Any]:
    return {
        "id": str(job.id),
        "target_id": job.target_id,
        "scanners": list(job.scanners),
        "upload_id": str(job.upload_id) if job.upload_id is not None else None,
        "status": job.status,
        "idempotency_key": job.idempotency_key,
        "created_at": iso(job.created_at),
        "started_at": iso(job.started_at),
        "finished_at": iso(job.finished_at),
        "cancelled_at": iso(job.cancelled_at),
    }


def run_to_dict(run: ScanRun) -> dict[str, Any]:
    return {
        "id": str(run.id),
        "job_id": str(run.job_id),
        "scanner": run.scanner,
        "profile": run.profile,
        "status": run.status,
        "exit_code": run.exit_code,
        "reason": run.reason,
        "tool_version": run.tool_version,
        "image_ref": run.image_ref,
        "started_at": iso(run.started_at),
        "finished_at": iso(run.finished_at),
    }


def check_to_dict(check: CheckResult) -> dict[str, Any]:
    return {
        "id": str(check.id),
        "job_id": str(check.job_id),
        "run_id": str(check.run_id) if check.run_id is not None else None,
        "check_key": check.check_key,
        "status": check.status,
        "reason": check.reason,
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Shape a stored finding row as the v1 Finding schema document."""
    return {
        "schema_version": SCHEMA_VERSION,
        "id": str(finding.id),
        "fingerprint": finding.fingerprint,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "cwe": finding.cwe,
        "owasp": finding.owasp,
        "cvss": finding.cvss,
        "target": finding.target,
        "location": finding.location,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "references": finding.references,
        "sources": finding.sources,
        "created_at": iso(finding.created_at),
    }
