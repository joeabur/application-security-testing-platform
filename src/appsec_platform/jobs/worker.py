"""Background worker: claims queued jobs (FOR UPDATE SKIP LOCKED) and runs scanners."""

from __future__ import annotations

import json
import logging
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.audit.service import append_audit_event
from appsec_platform.core.config import Settings
from appsec_platform.db.models import CheckResult, Finding, Job, ScanRun
from appsec_platform.findings.schema import TargetRef
from appsec_platform.jobs.docker import container_name
from appsec_platform.jobs.execution import (
    DockerScannerExecutor,
    ExecutionRequest,
    ScannerExecutor,
)
from appsec_platform.jobs.runner import run_command
from appsec_platform.jobs.uploads import extracted_source_dir
from appsec_platform.scanners.base import ScanOutcome
from appsec_platform.scanners.bola_config import (
    BolaConfig,
    bola_scope_checks,
    effective_bola_config,
    load_bola_config,
)
from appsec_platform.scanners.config import (
    DYNAMIC_SCANNERS,
    STATIC_SCANNERS,
    ScannersConfig,
    load_scanners_config,
)
from appsec_platform.scope.errors import ScopeViolation
from appsec_platform.scope.guard import ScopeGuard
from appsec_platform.scope.models import Allowlist, AllowlistEntry, load_allowlist

logger = logging.getLogger(__name__)


def target_url_for_entry(entry: AllowlistEntry) -> str:
    """Base URL a dynamic scanner starts from, derived only from the allowlist.

    Entries allowing ``/`` use the site root. Entries restricted to specific
    path prefixes (the lab fixture) start at their first allowed prefix, so a
    scanner never begins at a path outside the allowlist.
    """
    base = f"{entry.scheme}://{entry.host}:{entry.port}"
    prefixes = entry.allowed_path_prefixes
    if not prefixes or "/" in prefixes:
        return base + "/"
    return base + prefixes[0]


class Worker:
    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        *,
        executor: ScannerExecutor | None = None,
        scanners_config: ScannersConfig | None = None,
        allowlist: Allowlist | None = None,
        bola_config: BolaConfig | None = None,
        runner: Any = run_command,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.executor: ScannerExecutor = executor or DockerScannerExecutor()
        self.scanners_config = scanners_config or load_scanners_config(
            settings.scanners_config_path
        )
        self.allowlist = allowlist or load_allowlist(settings.allowlist_path)
        self.bola_config = bola_config or load_bola_config(settings.bola_config_path)
        self.runner = runner
        self._entries = {entry.id: entry for entry in self.allowlist.targets}
        self._scope = ScopeGuard(self.allowlist)

    # ----------------------------------------------------------------- claims
    def claim_next_job(self) -> uuid.UUID | None:
        """Atomically claim the oldest queued job; returns its id or None."""
        with self.session_factory() as session:
            job = session.execute(
                select(Job)
                .where(Job.status == "queued")
                .order_by(Job.created_at.asc(), Job.id.asc())
                .with_for_update(skip_locked=True)
                .limit(1)
            ).scalar_one_or_none()
            if job is None:
                session.rollback()
                return None
            job.status = "running"
            job.started_at = datetime.now(UTC)
            append_audit_event(
                session,
                actor="worker",
                event_type="job.started",
                target_id=job.target_id,
                decision="running",
                details={"job_id": str(job.id)},
            )
            session.commit()
            return uuid.UUID(str(job.id))

    # -------------------------------------------------------------- execution
    def _is_cancelled(self, job_id: uuid.UUID) -> bool:
        with self.session_factory() as session:
            status = session.execute(
                select(Job.status).where(Job.id == job_id)
            ).scalar_one_or_none()
            return status == "cancelled"

    def _mark_unfinished(
        self,
        session: Session,
        job: Job,
        runs: list[ScanRun],
        *,
        run_status: str,
        check_status: str,
        reason: str,
    ) -> None:
        now = datetime.now(UTC)
        for run in runs:
            if run.status in ("pending", "running"):
                run.status = run_status
                run.reason = reason
                run.finished_at = now
                check = session.execute(
                    select(CheckResult).where(CheckResult.run_id == run.id)
                ).scalar_one_or_none()
                if check is not None:
                    check.status = check_status
                    check.reason = reason

    def _finalize(self, session: Session, job_id: uuid.UUID) -> None:
        job = session.get(Job, job_id)
        if job is None:
            return
        runs = session.execute(select(ScanRun).where(ScanRun.job_id == job_id)).scalars().all()
        if job.status == "cancelled" or any(run.status == "running" for run in runs):
            return
        if all(run.status == "pending" for run in runs) and runs:
            return
        if job.status != "running":
            return
        now = datetime.now(UTC)
        job.finished_at = now
        if any(run.status == "error" for run in runs):
            job.status = "failed"
        else:
            job.status = "completed"
        append_audit_event(
            session,
            actor="worker",
            event_type="job.finished",
            target_id=job.target_id,
            decision=job.status,
            reason=None,
            details={"job_id": str(job.id)},
        )

    def execute_job(self, job_id: uuid.UUID) -> None:
        """Run every pending scan for a claimed job and finalise its state."""
        with self.session_factory() as session:
            job = session.get(Job, job_id)
            if job is None or job.status != "running":
                return
            target_id = job.target_id
            upload_id = job.upload_id
            runs = list(
                session.execute(
                    select(ScanRun).where(ScanRun.job_id == job_id).order_by(ScanRun.scanner.asc())
                ).scalars()
            )

        for run in runs:
            if run.status != "pending":
                continue
            run_id = uuid.UUID(str(run.id))
            scanner = run.scanner
            if self._is_cancelled(job_id):
                with self.session_factory() as session:
                    job_row = session.get(Job, job_id)
                    run_row = session.get(ScanRun, run_id)
                    if job_row is not None and run_row is not None:
                        self._mark_unfinished(
                            session,
                            job_row,
                            [run_row],
                            run_status="not_assessed",
                            check_status="NOT_ASSESSED",
                            reason="job cancelled",
                        )
                        session.commit()
                continue

            outcome = self._execute_run(
                job_id=job_id,
                run_id=run_id,
                scanner=scanner,
                target_id=target_id,
                upload_id=upload_id,
            )
            self._persist_outcome(job_id, run_id, scanner, target_id, outcome)

        with self.session_factory() as session:
            job_row = session.get(Job, job_id)
            if job_row is not None and job_row.status == "running":
                self._finalize(session, job_id)
                session.commit()

    def _execute_run(
        self,
        *,
        job_id: uuid.UUID,
        run_id: uuid.UUID,
        scanner: str,
        target_id: str,
        upload_id: uuid.UUID | None,
    ) -> ScanOutcome:
        if scanner not in self.scanners_config.scanners:
            return ScanOutcome.error(f"scanner_not_configured_{scanner}")
        config = self.scanners_config.scanners[scanner]
        entry = self._entries.get(target_id)
        if entry is None:
            return ScanOutcome.error("target_not_in_allowlist")

        source_dir = self.settings.data_dir
        target_url = ""
        bola_config: BolaConfig | None = None
        bola_config_path: Path | None = None
        if scanner in STATIC_SCANNERS:
            if upload_id is None:
                return ScanOutcome.not_assessed("upload_required")
            source_dir = extracted_source_dir(self.settings.data_dir, uuid.UUID(str(upload_id)))
            if not source_dir.is_dir():
                return ScanOutcome.error("source_archive_missing")
        elif scanner in DYNAMIC_SCANNERS:
            target_url = target_url_for_entry(entry)
            try:
                self._scope.match(target_url, "GET")
            except ScopeViolation:
                return ScanOutcome.not_assessed("target_url_not_in_scope")
            if scanner == "bola":
                preflight = self._prepare_bola(
                    entry=entry,
                    target_url=target_url,
                    output_dir=self.settings.data_dir / "runs" / str(run_id),
                )
                if isinstance(preflight, ScanOutcome):
                    return preflight
                bola_config, bola_config_path = preflight
        else:
            return ScanOutcome.error(f"unsupported_scanner_{scanner}")

        with self.session_factory() as session:
            run_row = session.get(ScanRun, run_id)
            if run_row is None:
                return ScanOutcome.error("scan_run_missing")
            run_row.status = "running"
            run_row.started_at = datetime.now(UTC)
            run_row.tool_version = config.tool_version
            run_row.image_ref = config.image
            check = session.execute(
                select(CheckResult).where(CheckResult.run_id == run_id)
            ).scalar_one_or_none()
            if check is not None:
                check.reason = "scan in progress"
            append_audit_event(
                session,
                actor="worker",
                event_type="scan.started",
                target_id=target_id,
                decision="running",
                details={"job_id": str(job_id), "run_id": str(run_id), "scanner": scanner},
            )
            session.commit()

        request = ExecutionRequest(
            scanner=scanner,
            run_id=str(run_id),
            job_id=str(job_id),
            target=TargetRef.from_allowlist_entry(entry),
            source_dir=source_dir,
            output_dir=self.settings.data_dir / "runs" / str(run_id),
            config=config,
            settings=self.settings,
            cancel_check=lambda: self._is_cancelled(job_id),
            runner=self.runner,
            target_url=target_url,
            bola_config=bola_config,
            bola_config_path=bola_config_path,
        )
        try:
            return self.executor.execute(request)
        except Exception:
            logger.exception("scanner executor raised for run %s", run_id)
            return ScanOutcome.error("scanner_executor_exception")

    def _prepare_bola(
        self,
        *,
        entry: AllowlistEntry,
        target_url: str,
        output_dir: Path,
    ) -> tuple[BolaConfig, Path] | ScanOutcome:
        """Preflight the BOLA check against the configured target and allowlist."""
        config = self.bola_config
        if config.target_id != entry.id:
            return ScanOutcome.not_assessed("bola_target_unsupported")
        for method, url in bola_scope_checks(config, target_url):
            try:
                self._scope.match(url, method)
            except ScopeViolation:
                return ScanOutcome.not_assessed("bola_endpoint_not_allowed")
        output_dir.mkdir(parents=True, exist_ok=True)
        config_path = output_dir / "bola-config.json"
        config_path.write_text(
            json.dumps(effective_bola_config(config, target_url), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return config, config_path

    def _persist_outcome(
        self,
        job_id: uuid.UUID,
        run_id: uuid.UUID,
        scanner: str,
        target_id: str,
        outcome: ScanOutcome,
    ) -> None:
        now = datetime.now(UTC)
        with self.session_factory() as session:
            job = session.get(Job, job_id)
            run = session.get(ScanRun, run_id)
            if job is None or run is None:
                return
            check = session.execute(
                select(CheckResult).where(CheckResult.run_id == run_id)
            ).scalar_one_or_none()

            if job.status == "cancelled":
                run.status = "not_assessed"
                run.reason = "job cancelled"
                run.finished_at = now
                run.exit_code = None
                if check is not None:
                    check.status = "NOT_ASSESSED"
                    check.reason = "job cancelled"
                append_audit_event(
                    session,
                    actor="worker",
                    event_type="scan.result",
                    target_id=target_id,
                    decision="cancelled",
                    reason="job cancelled",
                    details={
                        "job_id": str(job_id),
                        "run_id": str(run_id),
                        "scanner": scanner,
                        "check_status": "NOT_ASSESSED",
                    },
                )
                session.commit()
                return

            run.status = outcome.run_status
            run.exit_code = outcome.exit_code
            run.reason = outcome.reason
            run.finished_at = now
            for finding in outcome.findings:
                session.add(
                    Finding(
                        id=uuid.UUID(finding["id"]),
                        job_id=job_id,
                        scan_run_id=run_id,
                        fingerprint=finding["fingerprint"],
                        title=finding["title"],
                        description=finding["description"],
                        severity=finding["severity"],
                        confidence=finding["confidence"],
                        cwe=finding["cwe"],
                        owasp=finding["owasp"],
                        cvss=finding["cvss"],
                        target=finding["target"],
                        location=finding["location"],
                        evidence=finding["evidence"],
                        remediation=finding["remediation"],
                        references=finding["references"],
                        sources=finding["sources"],
                    )
                )
            if check is not None:
                check.status = outcome.check_status
                check.reason = outcome.reason
            append_audit_event(
                session,
                actor="worker",
                event_type="scan.result",
                target_id=target_id,
                decision=outcome.run_status,
                reason=outcome.reason,
                details={
                    "job_id": str(job_id),
                    "run_id": str(run_id),
                    "scanner": scanner,
                    "check_status": outcome.check_status,
                    "findings": len(outcome.findings),
                    "exit_code": outcome.exit_code,
                    "container": container_name(str(run_id)),
                },
            )
            session.commit()

    # ------------------------------------------------------------------ loops
    def run_once(self) -> bool:
        job_id = self.claim_next_job()
        if job_id is None:
            return False
        self.execute_job(job_id)
        return True

    def run_forever(self) -> None:
        logger.info("worker started")
        while True:
            try:
                worked = self.run_once()
            except Exception:
                logger.exception("worker loop error")
                worked = False
            if not worked:
                time.sleep(self.settings.worker_poll_interval_seconds)


def main() -> None:
    from appsec_platform.core.config import get_settings
    from appsec_platform.core.logging import configure_logging
    from appsec_platform.db.session import create_db_engine, create_session_factory

    settings = get_settings()
    configure_logging()
    engine = create_db_engine(settings)
    worker = Worker(settings, create_session_factory(engine))
    worker.run_forever()


if __name__ == "__main__":
    main()
