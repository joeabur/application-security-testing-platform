"""Job creation, inspection, cancellation, deduplicated findings and reports."""

from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from appsec_platform.api.auth import (
    Principal,
    audit,
    ensure_target_rate_limit,
    require_scope,
    utcnow,
)
from appsec_platform.api.errors import ApiError
from appsec_platform.api.schemas import CreateJobRequest
from appsec_platform.api.serializers import (
    check_to_dict,
    finding_to_dict,
    job_to_dict,
    run_to_dict,
)
from appsec_platform.core.ids import uuid7_str
from appsec_platform.db.models import CheckResult, Finding, Job, ScanRun, Upload
from appsec_platform.db.session import session_dependency
from appsec_platform.findings.dedup import dedupe_findings
from appsec_platform.reports.html import render_html
from appsec_platform.reports.pdf import render_pdf
from appsec_platform.reports.service import collect_report

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1", tags=["jobs"])

_REPORT_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _job_findings(session: Session, job_id: uuid.UUID, request: Request) -> list[dict[str, Any]]:
    rows = (
        session.execute(
            select(Finding)
            .where(Finding.job_id == job_id)
            .order_by(Finding.created_at.asc(), Finding.id.asc())
        )
        .scalars()
        .all()
    )
    return dedupe_findings(
        [finding_to_dict(row) for row in rows],
        aliases=request.app.state.rule_aliases,
        owasp_map=request.app.state.owasp_map,
        cap_text=request.app.state.redactor.redact_text,
    )


def _job_detail(session: Session, job: Job, request: Request) -> dict[str, Any]:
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
    findings_count = len(_job_findings(session, job.id, request))
    return {
        "job": job_to_dict(job),
        "runs": [run_to_dict(run) for run in runs],
        "checks": [check_to_dict(check) for check in checks],
        "findings_count": int(findings_count),
    }


def _get_job_or_404(session: Session, job_id: uuid.UUID, *, for_update: bool = False) -> Job:
    job = session.get(Job, job_id, with_for_update=for_update or None)
    if job is None:
        raise ApiError(404, "job_not_found", "job not found")
    return job


@router.post("/jobs", status_code=201)
def create_job(
    payload: CreateJobRequest,
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    principal: Annotated[Principal, Depends(require_scope("jobs:write"))],
) -> JSONResponse:
    actor = f"token:{principal.token_id}"

    # Idempotent replay: same token + key returns the original job.
    if payload.idempotency_key is not None:
        existing = session.execute(
            select(Job).where(
                Job.requested_by_token == principal.token_id,
                Job.idempotency_key == payload.idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is not None:
            return JSONResponse(status_code=200, content=_job_detail(session, existing, request))

    allowlist = request.app.state.allowlist
    scanners_config = request.app.state.scanners_config
    entry = next((t for t in allowlist.targets if t.id == payload.target_id), None)
    if entry is None:
        audit(
            session,
            actor=actor,
            event_type="job.rejected",
            decision="deny",
            target_id=payload.target_id,
            reason="unknown_target",
        )
        session.commit()
        raise ApiError(400, "unknown_target", "target_id is not in the allowlist")

    scanners = (
        list(payload.scanners)
        if payload.scanners is not None
        else list(scanners_config.default_scanners)
    )
    if not scanners:
        raise ApiError(422, "validation_error", "at least one scanner is required")
    unsupported = [scanner for scanner in scanners if scanner not in scanners_config.scanners]
    if unsupported:
        audit(
            session,
            actor=actor,
            event_type="job.rejected",
            decision="deny",
            target_id=payload.target_id,
            reason="unknown_scanner",
            details={"scanners": unsupported},
        )
        session.commit()
        raise ApiError(400, "unknown_scanner", "one or more scanners are not configured")

    if payload.upload_id is not None and session.get(Upload, payload.upload_id) is None:
        audit(
            session,
            actor=actor,
            event_type="job.rejected",
            decision="deny",
            target_id=payload.target_id,
            reason="unknown_upload",
        )
        session.commit()
        raise ApiError(400, "unknown_upload", "upload_id does not exist")

    ensure_target_rate_limit(request, session, principal=principal, target_id=payload.target_id)

    job_id = uuid.UUID(uuid7_str())
    now = utcnow()
    job = Job(
        id=job_id,
        target_id=payload.target_id,
        scanners=scanners,
        upload_id=payload.upload_id,
        status="queued",
        requested_by_token=principal.token_id,
        idempotency_key=payload.idempotency_key,
        created_at=now,
    )
    session.add(job)
    for scanner in scanners:
        config = scanners_config.scanners[scanner]
        run = ScanRun(
            id=uuid.UUID(uuid7_str()),
            job_id=job_id,
            scanner=scanner,
            profile=config.profile,
            status="pending",
        )
        session.add(run)
        session.flush()
        session.add(
            CheckResult(
                id=uuid.UUID(uuid7_str()),
                job_id=job_id,
                run_id=run.id,
                check_key=f"{scanner}:{config.profile}",
                status="NOT_ASSESSED",
                reason="queued",
            )
        )
    audit(
        session,
        actor=actor,
        event_type="job.created",
        decision="allow",
        target_id=payload.target_id,
        details={
            "job_id": str(job_id),
            "scanners": scanners,
            "upload_id": str(payload.upload_id) if payload.upload_id else None,
            "idempotency_key": payload.idempotency_key,
        },
    )
    try:
        session.commit()
    except IntegrityError:
        # Concurrent request with the same idempotency key won the race.
        session.rollback()
        if payload.idempotency_key is None:
            raise
        existing = session.execute(
            select(Job).where(
                Job.requested_by_token == principal.token_id,
                Job.idempotency_key == payload.idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is None:
            raise
        return JSONResponse(status_code=200, content=_job_detail(session, existing, request))
    return JSONResponse(status_code=201, content=_job_detail(session, job, request))


@router.get("/jobs/{job_id}")
def get_job(
    job_id: uuid.UUID,
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    _principal: Annotated[Principal, Depends(require_scope("jobs:read"))],
) -> dict[str, Any]:
    return _job_detail(session, _get_job_or_404(session, job_id), request)


@router.get("/jobs/{job_id}/findings")
def get_job_findings(
    job_id: uuid.UUID,
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    _principal: Annotated[Principal, Depends(require_scope("jobs:read"))],
) -> dict[str, Any]:
    _get_job_or_404(session, job_id)
    return {
        "job_id": str(job_id),
        "findings": _job_findings(session, job_id, request),
    }


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: uuid.UUID,
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    principal: Annotated[Principal, Depends(require_scope("jobs:write"))],
) -> dict[str, Any]:
    actor = f"token:{principal.token_id}"
    job = _get_job_or_404(session, job_id, for_update=True)
    if job.status in ("completed", "failed", "cancelled"):
        audit(
            session,
            actor=actor,
            event_type="job.cancel_rejected",
            decision="deny",
            target_id=job.target_id,
            reason=f"job_already_{job.status}",
            details={"job_id": str(job.id)},
        )
        session.commit()
        raise ApiError(409, "job_not_cancellable", f"job is already {job.status}")

    was_queued = job.status == "queued"
    now = utcnow()
    job.status = "cancelled"
    job.cancelled_at = now
    job.finished_at = now
    if was_queued:
        runs = session.execute(select(ScanRun).where(ScanRun.job_id == job.id)).scalars().all()
        for run in runs:
            if run.status == "pending":
                run.status = "not_assessed"
                run.reason = "job cancelled"
                run.finished_at = now
                check = session.execute(
                    select(CheckResult).where(CheckResult.run_id == run.id)
                ).scalar_one_or_none()
                if check is not None:
                    check.status = "NOT_ASSESSED"
                    check.reason = "job cancelled"
    audit(
        session,
        actor=actor,
        event_type="job.cancelled",
        decision="cancelled",
        target_id=job.target_id,
        details={"job_id": str(job.id), "was_queued": was_queued},
    )
    session.commit()
    return _job_detail(session, job, request)


@router.get("/jobs/{job_id}/report")
def get_job_report(
    job_id: uuid.UUID,
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    principal: Annotated[Principal, Depends(require_scope("reports:read"))],
    format: Literal["html", "pdf"] = "html",
) -> Response:
    job = _get_job_or_404(session, job_id)
    actor = f"token:{principal.token_id}"
    context = collect_report(
        session,
        job,
        aliases=request.app.state.rule_aliases,
        owasp_map=request.app.state.owasp_map,
        redactor=request.app.state.redactor,
    )
    try:
        if format == "html":
            html_body = render_html(context)
        else:
            pdf_body = render_pdf(context)
    except Exception as exc:
        logger.exception("report rendering failed for job %s", job_id)
        audit(
            session,
            actor=actor,
            event_type="report.requested",
            decision="deny",
            target_id=job.target_id,
            reason="render_failed",
            details={"job_id": str(job.id), "format": format},
        )
        session.commit()
        raise ApiError(500, "report_render_failed", "report rendering failed") from exc
    audit(
        session,
        actor=actor,
        event_type="report.requested",
        decision="allow",
        target_id=job.target_id,
        reason=None,
        details={
            "job_id": str(job.id),
            "format": format,
            "findings": len(context.findings),
            "not_run": len(context.not_run),
        },
    )
    session.commit()
    if format == "html":
        return HTMLResponse(content=html_body, headers=_REPORT_HEADERS)
    return Response(
        content=pdf_body,
        media_type="application/pdf",
        headers={
            **_REPORT_HEADERS,
            "Content-Disposition": f'attachment; filename="report-{job_id}.pdf"',
        },
    )
