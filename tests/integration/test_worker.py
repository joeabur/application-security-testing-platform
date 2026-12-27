"""Worker + API integration tests against PostgreSQL using fixture-backed fake executors."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.audit.service import verify_audit_chain
from appsec_platform.core.config import Settings
from appsec_platform.core.security import IssuedToken
from appsec_platform.db.models import AuditEvent, CheckResult, Finding, Job, ScanRun
from appsec_platform.jobs.execution import (
    DockerScannerExecutor,
    ExecutionRequest,
    ScanOutcome,
)
from appsec_platform.jobs.runner import ProcessResult
from appsec_platform.jobs.worker import Worker
from appsec_platform.scanners.config import load_scanners_config
from appsec_platform.scanners.semgrep import parse_semgrep_output
from appsec_platform.scanners.trivy import parse_trivy_output
from appsec_platform.scope.models import load_allowlist
from tests.integration.helpers import auth_header

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


class FixtureExecutor:
    """ScannerExecutor that returns outcomes parsed from the captured tool fixtures."""

    def __init__(self, modes: dict[str, str]) -> None:
        self.modes = modes
        self.requests: list[ExecutionRequest] = []

    def execute(self, request: ExecutionRequest) -> ScanOutcome:
        self.requests.append(request)
        mode = self.modes[request.scanner]
        if mode == "error":
            return ScanOutcome.error("simulated_crash", exit_code=2)
        if request.scanner == "semgrep":
            return parse_semgrep_output(
                (FIXTURES / "scanners/semgrep" / f"{mode}.json").read_bytes(),
                exit_code=1 if mode == "vulnerable" else 0,
                timed_out=False,
                target=request.target,
                scan_run_id=request.run_id,
                tool_version=request.config.tool_version,
            )
        if request.scanner == "trivy":
            return parse_trivy_output(
                (FIXTURES / "scanners/trivy" / f"{mode}.json").read_bytes(),
                exit_code=0,
                timed_out=False,
                target=request.target,
                scan_run_id=request.run_id,
                tool_version=request.config.tool_version,
            )
        raise AssertionError(f"unexpected scanner {request.scanner}")


def _make_worker(
    settings: Settings,
    session_factory: sessionmaker[Session],
    executor: Any,
    runner: Any = None,
) -> Worker:
    kwargs: dict[str, Any] = {
        "executor": executor,
        "scanners_config": load_scanners_config(ROOT / "config/scanners.yaml"),
        "allowlist": load_allowlist(ROOT / "config/allowlist.yaml"),
    }
    if runner is not None:
        kwargs["runner"] = runner
    return Worker(settings, session_factory, **kwargs)


def _upload_and_job(
    client: TestClient,
    headers: dict[str, str],
    **job_fields: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    upload = client.post(
        "/api/v1/uploads",
        headers=headers,
        files={
            "file": ("project.zip", (FIXTURES / "uploads/good.zip").read_bytes(), "application/zip")
        },
    )
    assert upload.status_code == 201, upload.text
    payload: dict[str, Any] = {
        "target_id": "lab-juice-shop",
        "upload_id": upload.json()["upload_id"],
    }
    payload.update(job_fields)
    job = client.post("/api/v1/jobs", headers=headers, json=payload)
    assert job.status_code == 201, job.text
    return upload.json(), job.json()


def _audit_types(session_factory: sessionmaker[Session]) -> list[str]:
    with session_factory() as session:
        rows = session.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars().all()
        return [row.event_type for row in rows]


def test_worker_runs_job_end_to_end_and_persists_findings(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    _, created = _upload_and_job(client, headers)
    job_id = uuid.UUID(created["job"]["id"])
    run_ids = {run["scanner"]: run["id"] for run in created["runs"]}

    executor = FixtureExecutor({"semgrep": "vulnerable", "trivy": "clean"})
    worker = _make_worker(settings, session_factory, executor)
    assert worker.claim_next_job() == job_id
    worker.execute_job(job_id)
    assert worker.run_once() is False

    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "completed"
    assert detail["job"]["started_at"] is not None
    assert detail["job"]["finished_at"] is not None
    assert detail["job"]["cancelled_at"] is None
    runs = {run["scanner"]: run for run in detail["runs"]}
    assert runs["semgrep"]["status"] == "completed"
    assert runs["semgrep"]["exit_code"] == 1
    assert runs["semgrep"]["reason"] == "2 finding(s)"
    assert runs["semgrep"]["tool_version"] == "1.189.0"
    assert runs["semgrep"]["image_ref"].startswith("semgrep/semgrep@sha256:")
    assert runs["trivy"]["status"] == "completed"
    assert runs["trivy"]["exit_code"] == 0
    assert runs["trivy"]["reason"] == "no vulnerable packages found"
    assert runs["trivy"]["tool_version"] == "0.77.0"
    assert runs["trivy"]["image_ref"].startswith("aquasec/trivy@sha256:")

    checks = {check["check_key"]: check for check in detail["checks"]}
    assert checks["semgrep:default"]["status"] == "FAIL"
    assert checks["semgrep:default"]["reason"] == "2 finding(s)"
    assert checks["semgrep:default"]["run_id"] == run_ids["semgrep"]
    assert checks["trivy:default"]["status"] == "PASS"
    assert checks["trivy:default"]["run_id"] == run_ids["trivy"]
    assert detail["findings_count"] == 2

    findings_response = client.get(f"/api/v1/jobs/{job_id}/findings", headers=headers)
    assert findings_response.status_code == 200
    findings = findings_response.json()["findings"]
    assert len(findings) == 2
    assert {finding["title"] for finding in findings} == {
        "python-subprocess-shell-true",
        "python-eval-untrusted",
    }
    for finding in findings:
        assert list(VALIDATOR.iter_errors(finding)) == []
        assert finding["sources"][0]["scan_run_id"] == run_ids["semgrep"]
        assert finding["sources"][0]["finding_id"] == finding["id"]
        assert finding["target"]["target_id"] == "lab-juice-shop"

    # Executor received only validated, fixed inputs.
    assert {request.scanner for request in executor.requests} == {"semgrep", "trivy"}
    for request in executor.requests:
        assert (
            request.source_dir
            == settings.data_dir / "uploads" / created["job"]["upload_id"] / "src"
        )
        assert request.output_dir == settings.data_dir / "runs" / request.run_id
        assert request.target.target_id == "lab-juice-shop"

    types = _audit_types(session_factory)
    assert types.count("job.started") == 1
    assert types.count("scan.started") == 2
    assert types.count("scan.result") == 2
    assert types.count("job.finished") == 1
    with session_factory() as session:
        result = verify_audit_chain(session)
        assert result.ok is True
        results = (
            session.execute(
                select(AuditEvent)
                .where(AuditEvent.event_type == "scan.result")
                .order_by(AuditEvent.seq)
            )
            .scalars()
            .all()
        )
        by_scanner = {row.details["scanner"]: row for row in results}
        assert by_scanner["semgrep"].details["check_status"] == "FAIL"
        assert by_scanner["semgrep"].details["findings"] == 2
        assert by_scanner["trivy"].details["check_status"] == "PASS"
        assert by_scanner["trivy"].details["findings"] == 0
        assert by_scanner["semgrep"].details["run_id"] == run_ids["semgrep"]


def test_worker_scanner_error_marks_job_failed(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    _, created = _upload_and_job(client, headers)
    job_id = uuid.UUID(created["job"]["id"])
    executor = FixtureExecutor({"semgrep": "error", "trivy": "clean"})
    worker = _make_worker(settings, session_factory, executor)
    assert worker.run_once() is True

    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "failed"
    runs = {run["scanner"]: run for run in detail["runs"]}
    assert runs["semgrep"]["status"] == "error"
    assert runs["semgrep"]["exit_code"] == 2
    assert runs["semgrep"]["reason"] == "simulated_crash"
    assert runs["trivy"]["status"] == "completed"
    checks = {check["check_key"]: check for check in detail["checks"]}
    assert checks["semgrep:default"]["status"] == "ERROR"
    assert checks["semgrep:default"]["reason"] == "simulated_crash"
    assert checks["trivy:default"]["status"] == "PASS"
    assert detail["findings_count"] == 0
    with session_factory() as session:
        job_row = session.get(Job, job_id)
        assert job_row is not None and job_row.finished_at is not None
        assert verify_audit_chain(session).ok is True


def test_worker_trivy_missing_db_is_not_assessed(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    _, created = _upload_and_job(client, headers, scanners=["trivy"])
    job_id = uuid.UUID(created["job"]["id"])
    assert not (settings.data_dir / "trivy-cache").exists()

    def must_not_run(*args: Any, **kwargs: Any) -> ProcessResult:
        raise AssertionError("docker runner must not be invoked when the Trivy DB is missing")

    worker = _make_worker(settings, session_factory, DockerScannerExecutor(), runner=must_not_run)
    assert worker.run_once() is True
    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "completed"
    run = detail["runs"][0]
    assert run["status"] == "not_assessed"
    assert run["reason"] == "trivy_db_missing"
    assert run["exit_code"] is None
    check = detail["checks"][0]
    assert check["status"] == "NOT_ASSESSED"
    assert check["reason"] == "trivy_db_missing"
    assert detail["findings_count"] == 0


def test_worker_upload_required_is_not_assessed(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    response = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={"target_id": "lab-juice-shop", "scanners": ["semgrep"]},
    )
    assert response.status_code == 201
    job_id = uuid.UUID(response.json()["job"]["id"])
    executor = FixtureExecutor({"semgrep": "vulnerable", "trivy": "clean"})
    worker = _make_worker(settings, session_factory, executor)
    assert worker.run_once() is True
    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "completed"
    assert detail["runs"][0]["status"] == "not_assessed"
    assert detail["runs"][0]["reason"] == "upload_required"
    assert detail["checks"][0]["status"] == "NOT_ASSESSED"
    assert executor.requests == []


def test_cancel_while_running_stops_before_next_scanner(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    _, created = _upload_and_job(client, headers)
    job_id = uuid.UUID(created["job"]["id"])

    class CancelDuringScan(FixtureExecutor):
        def __init__(self) -> None:
            super().__init__({"semgrep": "vulnerable", "trivy": "clean"})

        def execute(self, request: ExecutionRequest) -> ScanOutcome:
            self.requests.append(request)
            response = client.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers)
            assert response.status_code == 200
            assert request.cancel_check() is True
            return ScanOutcome.not_assessed("job_cancelled")

    executor = CancelDuringScan()
    worker = _make_worker(settings, session_factory, executor)
    assert worker.run_once() is True
    # Only the first scanner was started; the second saw the cancelled job and was skipped.
    assert [request.scanner for request in executor.requests] == ["semgrep"]

    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "cancelled"
    assert {run["status"] for run in detail["runs"]} == {"not_assessed"}
    assert {run["reason"] for run in detail["runs"]} == {"job cancelled"}
    assert {check["status"] for check in detail["checks"]} == {"NOT_ASSESSED"}
    assert {check["reason"] for check in detail["checks"]} == {"job cancelled"}
    assert detail["findings_count"] == 0
    types = _audit_types(session_factory)
    assert "job.finished" not in types
    with session_factory() as session:
        assert verify_audit_chain(session).ok is True
        runs = session.execute(select(ScanRun).where(ScanRun.job_id == job_id)).scalars().all()
        assert len(runs) == 2
        checks = (
            session.execute(select(CheckResult).where(CheckResult.job_id == job_id)).scalars().all()
        )
        assert len(checks) == 2
        assert (
            session.execute(
                select(func.count()).select_from(Finding).where(Finding.job_id == job_id)
            ).scalar_one()
            == 0
        )


def test_cancelled_queued_job_is_never_claimed(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    job = client.post("/api/v1/jobs", headers=headers, json={"target_id": "lab-juice-shop"}).json()
    job_id = job["job"]["id"]
    assert client.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers).status_code == 200
    worker = _make_worker(
        settings, session_factory, FixtureExecutor({"semgrep": "clean", "trivy": "clean"})
    )
    assert worker.claim_next_job() is None


def test_claim_uses_for_update_skip_locked(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    created = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={"target_id": "lab-juice-shop", "scanners": ["semgrep"]},
    ).json()
    job_id = uuid.UUID(created["job"]["id"])
    worker = _make_worker(
        settings, session_factory, FixtureExecutor({"semgrep": "clean", "trivy": "clean"})
    )
    with session_factory() as locker:
        locked = locker.execute(
            select(Job).where(Job.status == "queued").with_for_update(skip_locked=True)
        ).scalar_one()
        assert locked.id == job_id
        # Another worker cannot see the locked row while the transaction is open.
        assert worker.claim_next_job() is None
        locker.rollback()
    assert worker.claim_next_job() == job_id
    worker.execute_job(job_id)
    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "completed"


def test_jobs_are_claimed_and_run_in_creation_order(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    import time

    headers = auth_header(writer_token)
    first = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={"target_id": "lab-juice-shop", "scanners": ["semgrep"]},
    ).json()["job"]["id"]
    time.sleep(0.01)
    second = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={"target_id": "lab-juice-shop", "scanners": ["semgrep"]},
    ).json()["job"]["id"]
    worker = _make_worker(
        settings, session_factory, FixtureExecutor({"semgrep": "clean", "trivy": "clean"})
    )
    assert worker.claim_next_job() == uuid.UUID(first)
    worker.execute_job(uuid.UUID(first))
    assert worker.claim_next_job() == uuid.UUID(second)
    worker.execute_job(uuid.UUID(second))
    assert worker.claim_next_job() is None
    with session_factory() as session:
        statuses = session.execute(select(Job.status)).scalars().all()
        assert statuses == ["completed", "completed"]


@pytest.mark.parametrize("scanner", ["semgrep", "trivy"])
def test_unconfigured_scanner_in_db_is_error(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
    scanner: str,
) -> None:
    headers = auth_header(writer_token)
    created = client.post(
        "/api/v1/jobs", headers=headers, json={"target_id": "lab-juice-shop", "scanners": [scanner]}
    ).json()
    job_id = uuid.UUID(created["job"]["id"])
    worker = _make_worker(
        settings,
        session_factory,
        DockerScannerExecutor(),
        runner=lambda *a, **k: ProcessResult(0, False, False, "", ""),
    )
    # Drop the scanner from configuration after the job was queued.
    worker.scanners_config = worker.scanners_config.model_copy(
        update={
            "scanners": {k: v for k, v in worker.scanners_config.scanners.items() if k != scanner}
        }
    )
    assert worker.run_once() is True
    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
    assert detail["job"]["status"] == "failed"
    assert detail["checks"][0]["status"] == "ERROR"
    assert detail["checks"][0]["reason"] == f"scanner_not_configured_{scanner}"
