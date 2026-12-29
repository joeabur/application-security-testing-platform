"""API integration tests against PostgreSQL (auth, scopes, rate limits, uploads, jobs)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.api.app import create_app
from appsec_platform.api.ratelimit import ApiRateLimiter
from appsec_platform.audit.service import verify_audit_chain
from appsec_platform.core.config import Settings
from appsec_platform.core.security import IssuedToken
from appsec_platform.db.models import (
    ApiToken,
    AuditEvent,
    CheckResult,
    Finding,
    Job,
    ScanRun,
    Upload,
)
from appsec_platform.db.session import create_db_engine, create_session_factory
from tests.integration.helpers import ALL_SCOPES, auth_header

ROOT = Path(__file__).resolve().parents[2]
UPLOAD_FIXTURES = ROOT / "tests/fixtures/uploads"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


class FakeClock:
    def __init__(self) -> None:
        self.now = 10_000.0

    def __call__(self) -> float:
        return self.now


def _audit_rows(session_factory: sessionmaker[Session]) -> list[AuditEvent]:
    with session_factory() as session:
        return list(session.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars())


def _audit_text(session_factory: sessionmaker[Session]) -> str:
    rows = _audit_rows(session_factory)
    return json.dumps(
        [
            {
                "actor": row.actor,
                "event_type": row.event_type,
                "target_id": row.target_id,
                "decision": row.decision,
                "reason": row.reason,
                "details": row.details,
            }
            for row in rows
        ],
        default=str,
    )


def _upload(
    client: TestClient,
    headers: dict[str, str],
    fixture: str | bytes = "good.zip",
    filename: str = "project.zip",
) -> Any:
    data = (UPLOAD_FIXTURES / fixture).read_bytes() if isinstance(fixture, str) else fixture
    return client.post(
        "/api/v1/uploads",
        headers=headers,
        files={"file": (filename, data, "application/zip")},
    )


def _create_job(
    client: TestClient,
    headers: dict[str, str],
    **body: Any,
) -> Any:
    payload: dict[str, Any] = {"target_id": "lab-juice-shop"}
    payload.update(body)
    return client.post("/api/v1/jobs", headers=headers, json=payload)


# --------------------------------------------------------------------- health


def test_health_and_ready(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}
    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "database": "ok"}


def test_readyz_reports_503_when_database_unreachable(settings: Settings) -> None:
    broken = settings.model_copy(
        update={"database_url": "postgresql+psycopg://appsec:appsec@127.0.0.1:1/appsec"}
    )
    engine = create_db_engine(broken)
    try:
        app = create_app(settings=broken, session_factory=create_session_factory(engine))
        with TestClient(app) as client:
            response = client.get("/readyz")
        assert response.status_code == 503
        assert response.json() == {"status": "not_ready", "database": "unavailable"}
    finally:
        engine.dispose()


# ----------------------------------------------------------------------- auth


def test_missing_authorization_is_401_and_audited(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    response = client.get(f"/api/v1/jobs/{uuid.uuid4()}")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthorized"
    failures = [row for row in _audit_rows(session_factory) if row.event_type == "auth.failure"]
    assert [(row.actor, row.reason) for row in failures] == [("anonymous", "missing_authorization")]


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        ("Basic abc", "malformed_authorization"),
        ("Bearer", "malformed_authorization"),
        ("Bearer not-a-token", "malformed_token"),
        ("Bearer ast_zzzz_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "malformed_token"),
    ],
)
def test_malformed_authorization_is_401(
    client: TestClient,
    session_factory: sessionmaker[Session],
    header: str,
    reason: str,
) -> None:
    response = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers={"Authorization": header})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"
    failures = [row for row in _audit_rows(session_factory) if row.event_type == "auth.failure"]
    assert failures[-1].reason == reason


def test_wrong_secret_and_unknown_token_are_401(
    client: TestClient,
    make_token: Callable[..., IssuedToken],
    session_factory: sessionmaker[Session],
) -> None:
    issued = make_token()
    prefix, _, _ = issued.token.rpartition("_")
    wrong = f"{prefix}_{'A' * 43}"
    response = client.get(
        f"/api/v1/jobs/{uuid.uuid4()}", headers={"Authorization": f"Bearer {wrong}"}
    )
    assert response.status_code == 401
    unknown = f"ast_{'0' * 16}_{'A' * 43}"
    response2 = client.get(
        f"/api/v1/jobs/{uuid.uuid4()}", headers={"Authorization": f"Bearer {unknown}"}
    )
    assert response2.status_code == 401
    failures = [row for row in _audit_rows(session_factory) if row.event_type == "auth.failure"]
    assert [row.reason for row in failures] == ["invalid_token", "invalid_token"]
    assert failures[0].actor == f"token:{issued.token_id}"
    text = _audit_text(session_factory)
    assert issued.token not in text
    assert wrong not in text
    assert unknown not in text


def test_revoked_token_is_rejected(
    client: TestClient, make_token: Callable[..., IssuedToken]
) -> None:
    issued = make_token(revoked=True)
    response = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers=auth_header(issued))
    assert response.status_code == 401


def test_valid_token_authenticates_audits_and_updates_last_used(
    client: TestClient,
    make_token: Callable[..., IssuedToken],
    session_factory: sessionmaker[Session],
) -> None:
    issued = make_token()
    response = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers=auth_header(issued))
    assert response.status_code == 404
    assert response.json()["error"] == {"code": "job_not_found", "message": "job not found"}
    rows = _audit_rows(session_factory)
    assert [(r.actor, r.event_type, r.decision) for r in rows] == [
        (f"token:{issued.token_id}", "auth.success", "allow")
    ]
    with session_factory() as session:
        token_row = session.get(ApiToken, issued.token_id)
        assert token_row is not None and token_row.last_used_at is not None
    assert issued.token not in _audit_text(session_factory)


def test_scopes_are_enforced(
    client: TestClient,
    make_token: Callable[..., IssuedToken],
    session_factory: sessionmaker[Session],
) -> None:
    reader = make_token(("jobs:read",), name="reader")
    writer = make_token(("jobs:write",), name="writer")
    reports = make_token(("reports:read",), name="reports")

    # reader cannot upload or create jobs
    assert _upload(client, auth_header(reader)).status_code == 403
    created = _create_job(client, auth_header(reader))
    assert created.status_code == 403
    assert created.json()["error"]["code"] == "insufficient_scope"

    # writer can create a job but cannot read it or request a report
    job_response = _create_job(client, auth_header(writer))
    assert job_response.status_code == 201
    job_id = job_response.json()["job"]["id"]
    assert client.get(f"/api/v1/jobs/{job_id}", headers=auth_header(writer)).status_code == 403
    assert (
        client.get(f"/api/v1/jobs/{job_id}/findings", headers=auth_header(writer)).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/jobs/{job_id}/report", headers=auth_header(writer)).status_code == 403
    )
    assert (
        client.post(f"/api/v1/jobs/{job_id}/cancel", headers=auth_header(reader)).status_code == 403
    )

    # a separate reader token can read jobs created by the writer token
    assert client.get(f"/api/v1/jobs/{job_id}", headers=auth_header(reader)).status_code == 200
    assert (
        client.get(f"/api/v1/jobs/{job_id}/report", headers=auth_header(reader)).status_code == 403
    )

    # reports token can render the report but cannot read jobs or findings
    report = client.get(f"/api/v1/jobs/{job_id}/report", headers=auth_header(reports))
    assert report.status_code == 200
    assert report.headers["content-type"].startswith("text/html")
    assert "Tests that did not run" in report.text
    assert client.get(f"/api/v1/jobs/{job_id}", headers=auth_header(reports)).status_code == 403
    assert (
        client.get(f"/api/v1/jobs/{job_id}/findings", headers=auth_header(reports)).status_code
        == 403
    )

    denied = [row for row in _audit_rows(session_factory) if row.event_type == "authz.denied"]
    # upload, create, get, findings, report, cancel, report, get, findings = 9 scope denials.
    assert len(denied) == 9
    assert all(row.decision == "deny" and row.reason == "insufficient_scope" for row in denied)


# ---------------------------------------------------------------- rate limits


def test_token_rate_limit_returns_429_with_retry_after(
    settings: Settings,
    session_factory: sessionmaker[Session],
    make_token: Callable[..., IssuedToken],
) -> None:
    clock = FakeClock()
    limiter = ApiRateLimiter(
        token_rate=1.0, token_burst=1, target_rate=100.0, target_burst=100, clock=clock
    )
    app = create_app(settings=settings, session_factory=session_factory, limiter=limiter)
    issued = make_token()
    with TestClient(app) as client:
        first = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers=auth_header(issued))
        assert first.status_code == 404
        second = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers=auth_header(issued))
        assert second.status_code == 429
        assert second.json()["error"]["code"] == "rate_limited"
        assert second.headers["Retry-After"] == "1"
        clock.now += 1.0
        third = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers=auth_header(issued))
        assert third.status_code == 404
    events = [row.event_type for row in _audit_rows(session_factory)]
    assert events.count("auth.rate_limited") == 1
    assert events.count("auth.success") == 2


def test_wrong_secret_does_not_consume_real_token_bucket(
    settings: Settings,
    session_factory: sessionmaker[Session],
    make_token: Callable[..., IssuedToken],
) -> None:
    clock = FakeClock()
    limiter = ApiRateLimiter(
        token_rate=1.0, token_burst=1, target_rate=100.0, target_burst=100, clock=clock
    )
    app = create_app(settings=settings, session_factory=session_factory, limiter=limiter)
    issued = make_token()
    wrong = {"Authorization": f"Bearer ast_{issued.token_id}_{'A' * 32}"}
    job_url = f"/api/v1/jobs/{uuid.uuid4()}"
    with TestClient(app) as client:
        # Invalid attempts for the real token id are allowed one per burst, then
        # rate-limited by client key; they never touch the real token's bucket.
        assert client.get(job_url, headers=wrong).status_code == 401
        limited_invalid = client.get(job_url, headers=wrong)
        assert limited_invalid.status_code == 429
        assert limited_invalid.json()["error"]["code"] == "rate_limited"

        assert client.get(job_url, headers=auth_header(issued)).status_code == 404
        limited_real = client.get(job_url, headers=auth_header(issued))
        assert limited_real.status_code == 429
        assert limited_real.headers["Retry-After"] == "1"

    rows = _audit_rows(session_factory)
    rate_limited_reasons = [r.reason for r in rows if r.event_type == "auth.rate_limited"]
    assert rate_limited_reasons == ["invalid_auth_rate_limit", "token_rate_limit"]
    assert [r.reason for r in rows if r.event_type == "auth.failure"] == ["invalid_token"]


def test_target_rate_limit_returns_429_and_is_audited(
    settings: Settings,
    session_factory: sessionmaker[Session],
    make_token: Callable[..., IssuedToken],
) -> None:
    clock = FakeClock()
    limiter = ApiRateLimiter(
        token_rate=100.0, token_burst=100, target_rate=0.5, target_burst=1, clock=clock
    )
    app = create_app(settings=settings, session_factory=session_factory, limiter=limiter)
    issued = make_token()
    with TestClient(app) as client:
        first = _create_job(client, auth_header(issued))
        assert first.status_code == 201
        second = _create_job(client, auth_header(issued))
        assert second.status_code == 429
        assert second.json()["error"]["code"] == "rate_limited"
        assert second.headers["Retry-After"] == "2"
        # A different target has its own bucket.
        third = _create_job(client, auth_header(issued), target_id="lab-crapi")
        assert third.status_code == 201
        clock.now += 2.0
        assert _create_job(client, auth_header(issued)).status_code == 201
    with session_factory() as session:
        assert session.execute(select(func.count()).select_from(Job)).scalar_one() == 3
    limited = [row for row in _audit_rows(session_factory) if row.event_type == "job.rate_limited"]
    assert len(limited) == 1
    assert limited[0].target_id == "lab-juice-shop"
    assert limited[0].reason == "target_rate_limit"


# -------------------------------------------------------------------- uploads


def test_upload_good_archive(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    response = _upload(client, auth_header(writer_token), filename="../../project.zip")
    assert response.status_code == 201
    body = response.json()
    upload_id = body["upload_id"]
    assert isinstance(uuid.UUID(upload_id), uuid.UUID)
    assert uuid.UUID(upload_id).version == 7
    assert body["original_name"] == "project.zip"
    assert body["file_count"] == 2
    assert body["size_bytes"] == (UPLOAD_FIXTURES / "good.zip").stat().st_size
    assert len(body["sha256"]) == 64

    with session_factory() as session:
        row = session.get(Upload, uuid.UUID(upload_id))
        assert row is not None
        assert row.sha256 == body["sha256"]
        assert row.stored_path == f"uploads/{upload_id}/archive.zip"
    src = settings.data_dir / "uploads" / upload_id / "src"
    assert (src / "app.py").is_file()
    assert (src / "nested" / "requirements.txt").read_text() == "requests==2.33.0\n"
    events = [row for row in _audit_rows(session_factory) if row.event_type == "upload.stored"]
    assert len(events) == 1
    assert events[0].actor == f"token:{writer_token.token_id}"
    assert events[0].details["upload_id"] == upload_id


@pytest.mark.parametrize(
    ("fixture", "status", "code"),
    [
        ("notzip.zip", 400, "invalid_zip"),
        ("traversal.zip", 400, "path_traversal"),
        ("nested_traversal.zip", 400, "path_traversal"),
        ("absolute.zip", 400, "absolute_path_not_allowed"),
        ("symlink.zip", 400, "symlink_not_allowed"),
        ("special.zip", 400, "special_file_not_allowed"),
        ("encrypted.zip", 400, "encrypted_entry"),
        ("duplicate.zip", 400, "duplicate_entry"),
        ("empty.zip", 400, "empty_archive"),
    ],
)
def test_upload_rejects_hostile_archives_and_audits(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
    settings: Settings,
    fixture: str,
    status: int,
    code: str,
) -> None:
    response = _upload(client, auth_header(writer_token), fixture)
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    with session_factory() as session:
        assert session.execute(select(Upload)).scalars().all() == []
    assert not (settings.data_dir / "uploads").exists() or not any(
        (settings.data_dir / "uploads").iterdir()
    )
    rejected = [row for row in _audit_rows(session_factory) if row.event_type == "upload.rejected"]
    assert [row.reason for row in rejected] == [code]
    assert rejected[0].decision == "deny"


def test_upload_over_size_limit_returns_413(
    settings: Settings,
    session_factory: sessionmaker[Session],
    make_token: Callable[..., IssuedToken],
) -> None:
    small = settings.model_copy(update={"max_upload_bytes": 64})
    app = create_app(settings=small, session_factory=session_factory)
    issued = make_token()
    with TestClient(app) as client:
        response = _upload(client, auth_header(issued), "good.zip")
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "upload_too_large"
    rejected = [row for row in _audit_rows(session_factory) if row.event_type == "upload.rejected"]
    assert [row.reason for row in rejected] == ["upload_too_large"]


@pytest.mark.parametrize(
    ("fixture", "override", "status", "code"),
    [
        ("bomb.zip", {"max_extracted_bytes": 512}, 413, "archive_too_large"),
        ("many.zip", {"max_upload_files": 2}, 400, "too_many_files"),
    ],
)
def test_upload_archive_caps_are_enforced(
    settings: Settings,
    session_factory: sessionmaker[Session],
    writer_token: IssuedToken,
    fixture: str,
    override: dict[str, Any],
    status: int,
    code: str,
) -> None:
    small = settings.model_copy(update=override)
    app = create_app(settings=small, session_factory=session_factory)
    with TestClient(app) as client:
        response = _upload(client, auth_header(writer_token), fixture)
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    with session_factory() as session:
        assert session.execute(select(Upload)).scalars().all() == []
    rejected = [row for row in _audit_rows(session_factory) if row.event_type == "upload.rejected"]
    assert [row.reason for row in rejected] == [code]


def test_upload_requires_file_field(client: TestClient, writer_token: IssuedToken) -> None:
    response = client.post("/api/v1/uploads", headers=auth_header(writer_token))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


# ----------------------------------------------------------------------- jobs


def test_create_job_default_scanners_and_detail(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
) -> None:
    upload = _upload(client, auth_header(writer_token)).json()
    response = _create_job(client, auth_header(writer_token), upload_id=upload["upload_id"])
    assert response.status_code == 201
    body = response.json()
    job = body["job"]
    assert job["target_id"] == "lab-juice-shop"
    assert job["scanners"] == ["semgrep", "trivy"]
    assert job["upload_id"] == upload["upload_id"]
    assert job["status"] == "queued"
    assert job["idempotency_key"] is None
    assert job["started_at"] is None and job["finished_at"] is None and job["cancelled_at"] is None
    assert uuid.UUID(job["id"]).version == 7
    assert len(body["runs"]) == 2
    for run in body["runs"]:
        assert run["status"] == "pending"
        assert run["profile"] == "default"
        assert run["exit_code"] is None
        assert run["tool_version"] is None
        assert run["image_ref"] is None
    assert len(body["checks"]) == 2
    assert {check["check_key"] for check in body["checks"]} == {"semgrep:default", "trivy:default"}
    assert {check["status"] for check in body["checks"]} == {"NOT_ASSESSED"}
    assert {check["reason"] for check in body["checks"]} == {"queued"}
    assert body["findings_count"] == 0

    again = client.get(f"/api/v1/jobs/{job['id']}", headers=auth_header(writer_token))
    assert again.status_code == 200
    assert again.json() == body

    events = [row for row in _audit_rows(session_factory) if row.event_type == "job.created"]
    assert len(events) == 1
    assert events[0].actor == f"token:{writer_token.token_id}"
    assert events[0].target_id == "lab-juice-shop"
    assert events[0].details["job_id"] == job["id"]
    assert events[0].details["scanners"] == ["semgrep", "trivy"]


def test_create_job_single_scanner_without_upload(
    client: TestClient, writer_token: IssuedToken
) -> None:
    response = _create_job(client, auth_header(writer_token), scanners=["semgrep"])
    assert response.status_code == 201
    body = response.json()
    assert body["job"]["scanners"] == ["semgrep"]
    assert body["job"]["upload_id"] is None
    assert [run["scanner"] for run in body["runs"]] == ["semgrep"]
    assert [check["check_key"] for check in body["checks"]] == ["semgrep:default"]


def test_create_job_dynamic_scanners_without_upload(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    response = _create_job(client, headers, target_id="lab-juice-shop", scanners=["zap", "nuclei"])
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["job"]["scanners"] == ["zap", "nuclei"]
    assert body["job"]["upload_id"] is None
    assert {run["scanner"]: run["profile"] for run in body["runs"]} == {
        "zap": "baseline-passive",
        "nuclei": "bundled-allowlist",
    }
    assert {check["check_key"] for check in body["checks"]} == {
        "zap:baseline-passive",
        "nuclei:bundled-allowlist",
    }
    assert {check["status"] for check in body["checks"]} == {"NOT_ASSESSED"}
    assert {check["reason"] for check in body["checks"]} == {"queued"}

    bola = _create_job(client, headers, target_id="lab-crapi", scanners=["bola"])
    assert bola.status_code == 201, bola.text
    bola_body = bola.json()
    assert bola_body["job"]["scanners"] == ["bola"]
    assert bola_body["job"]["upload_id"] is None
    assert [run["profile"] for run in bola_body["runs"]] == ["crapi-bola"]
    assert [check["check_key"] for check in bola_body["checks"]] == ["bola:crapi-bola"]

    events = [row for row in _audit_rows(session_factory) if row.event_type == "job.created"]
    assert [event.details["scanners"] for event in events] == [["zap", "nuclei"], ["bola"]]


def test_create_job_validation_errors(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    unknown_target = _create_job(client, headers, target_id="lab-nope")
    assert unknown_target.status_code == 400
    assert unknown_target.json()["error"]["code"] == "unknown_target"

    unknown_upload = _create_job(client, headers, upload_id=str(uuid.uuid4()))
    assert unknown_upload.status_code == 400
    assert unknown_upload.json()["error"]["code"] == "unknown_upload"

    unknown_scanner = _create_job(client, headers, scanners=["masscan"])
    assert unknown_scanner.status_code == 422
    assert unknown_scanner.json()["error"]["code"] == "validation_error"

    empty_scanners = _create_job(client, headers, scanners=[])
    assert empty_scanners.status_code == 422
    assert empty_scanners.json()["error"]["code"] == "validation_error"

    duplicate_scanners = _create_job(client, headers, scanners=["semgrep", "semgrep"])
    assert duplicate_scanners.status_code == 422

    extra_field = _create_job(client, headers, command="curl evil.example")
    assert extra_field.status_code == 422
    error = extra_field.json()["error"]
    assert error["code"] == "validation_error"
    assert "curl evil.example" not in json.dumps(error)

    bad_key = _create_job(client, headers, idempotency_key="bad key!")
    assert bad_key.status_code == 422

    with session_factory() as session:
        assert session.execute(select(Job)).scalars().all() == []
    rejected = [row for row in _audit_rows(session_factory) if row.event_type == "job.rejected"]
    assert [(row.reason, row.target_id) for row in rejected] == [
        ("unknown_target", "lab-nope"),
        ("unknown_upload", "lab-juice-shop"),
    ]


def test_idempotency_key_returns_original_job(
    client: TestClient,
    make_token: Callable[..., IssuedToken],
    session_factory: sessionmaker[Session],
) -> None:
    token_a = make_token(ALL_SCOPES, name="a")
    token_b = make_token(ALL_SCOPES, name="b")
    first = _create_job(client, auth_header(token_a), idempotency_key="scan-001")
    assert first.status_code == 201
    job_id = first.json()["job"]["id"]

    replay = _create_job(client, auth_header(token_a), idempotency_key="scan-001")
    assert replay.status_code == 200
    assert replay.json() == first.json()

    other_key = _create_job(client, auth_header(token_a), idempotency_key="scan-002")
    assert other_key.status_code == 201
    assert other_key.json()["job"]["id"] != job_id

    # Keys are scoped per token.
    other_token = _create_job(client, auth_header(token_b), idempotency_key="scan-001")
    assert other_token.status_code == 201
    assert other_token.json()["job"]["id"] not in (job_id, other_key.json()["job"]["id"])

    with session_factory() as session:
        assert len(session.execute(select(Job)).scalars().all()) == 3
    created = [row for row in _audit_rows(session_factory) if row.event_type == "job.created"]
    assert len(created) == 3


def test_job_not_found_and_findings_empty(client: TestClient, writer_token: IssuedToken) -> None:
    missing = client.get(f"/api/v1/jobs/{uuid.uuid4()}", headers=auth_header(writer_token))
    assert missing.status_code == 404
    missing_findings = client.get(
        f"/api/v1/jobs/{uuid.uuid4()}/findings", headers=auth_header(writer_token)
    )
    assert missing_findings.status_code == 404
    job = _create_job(client, auth_header(writer_token)).json()["job"]
    findings = client.get(f"/api/v1/jobs/{job['id']}/findings", headers=auth_header(writer_token))
    assert findings.status_code == 200
    assert findings.json() == {"job_id": job["id"], "findings": []}


def test_cancel_queued_job(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    job = _create_job(client, headers).json()["job"]
    response = client.post(f"/api/v1/jobs/{job['id']}/cancel", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["job"]["status"] == "cancelled"
    assert body["job"]["cancelled_at"] is not None
    assert body["job"]["finished_at"] is not None
    assert {run["status"] for run in body["runs"]} == {"not_assessed"}
    assert {run["reason"] for run in body["runs"]} == {"job cancelled"}
    assert {run["finished_at"] is not None for run in body["runs"]} == {True}
    assert {check["status"] for check in body["checks"]} == {"NOT_ASSESSED"}
    assert {check["reason"] for check in body["checks"]} == {"job cancelled"}

    second = client.post(f"/api/v1/jobs/{job['id']}/cancel", headers=headers)
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "job_not_cancellable"

    events = [row.event_type for row in _audit_rows(session_factory)]
    assert events.count("job.cancelled") == 1
    assert events.count("job.cancel_rejected") == 1


@pytest.mark.parametrize("status", ["completed", "failed"])
def test_cancel_finished_job_is_conflict(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
    status: str,
) -> None:
    headers = auth_header(writer_token)
    job = _create_job(client, headers).json()["job"]
    with session_factory() as session:
        row = session.get(Job, uuid.UUID(job["id"]))
        assert row is not None
        row.status = status
        session.commit()
    response = client.post(f"/api/v1/jobs/{job['id']}/cancel", headers=headers)
    assert response.status_code == 409


def test_cancel_unknown_job_is_404(client: TestClient, writer_token: IssuedToken) -> None:
    response = client.post(f"/api/v1/jobs/{uuid.uuid4()}/cancel", headers=auth_header(writer_token))
    assert response.status_code == 404


def test_report_renders_html_and_pdf_with_headers_and_audit(
    client: TestClient,
    make_token: Callable[..., IssuedToken],
    session_factory: sessionmaker[Session],
) -> None:
    reports = make_token(("reports:read",), name="reports")
    writer = make_token(ALL_SCOPES, name="writer")
    writer_headers = auth_header(writer)
    job = _create_job(client, writer_headers).json()["job"]
    job_id = uuid.UUID(job["id"])

    hostile = json.loads((ROOT / "tests/fixtures/reports/hostile_findings.json").read_text())
    finding = json.loads(json.dumps(hostile[0]).replace("CANARY_BASE", "http://127.0.0.1:9"))
    with session_factory() as session:
        job_row = session.get(Job, job_id)
        assert job_row is not None
        runs = (
            session.execute(
                select(ScanRun).where(ScanRun.job_id == job_id).order_by(ScanRun.scanner)
            )
            .scalars()
            .all()
        )
        semgrep_run = next(run for run in runs if run.scanner == "semgrep")
        trivy_run = next(run for run in runs if run.scanner == "trivy")
        semgrep_run.status = "completed"
        semgrep_run.exit_code = 1
        semgrep_run.reason = "1 finding(s)"
        semgrep_run.tool_version = "1.189.0"
        semgrep_run.image_ref = "semgrep/semgrep@sha256:" + "a" * 64
        semgrep_run.started_at = datetime(2026, 12, 28, 0, 0, 1, tzinfo=UTC)
        semgrep_run.finished_at = datetime(2026, 12, 28, 0, 0, 4, tzinfo=UTC)
        trivy_run.status = "not_assessed"
        trivy_run.exit_code = None
        trivy_run.reason = "missing_trivy_db"
        trivy_run.started_at = datetime(2026, 12, 28, 0, 0, 1, tzinfo=UTC)
        trivy_run.finished_at = datetime(2026, 12, 28, 0, 0, 5, tzinfo=UTC)
        job_row.status = "completed"
        job_row.started_at = datetime(2026, 12, 28, 0, 0, 1, tzinfo=UTC)
        job_row.finished_at = datetime(2026, 12, 28, 0, 0, 6, tzinfo=UTC)
        semgrep_check = session.execute(
            select(CheckResult).where(CheckResult.run_id == semgrep_run.id)
        ).scalar_one()
        semgrep_check.status = "FAIL"
        semgrep_check.reason = "1 finding(s)"
        trivy_check = session.execute(
            select(CheckResult).where(CheckResult.run_id == trivy_run.id)
        ).scalar_one()
        trivy_check.status = "NOT_ASSESSED"
        trivy_check.reason = "missing_trivy_db"
        session.add(
            Finding(
                id=uuid.UUID(finding["id"]),
                job_id=job_id,
                scan_run_id=semgrep_run.id,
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
                created_at=datetime(2026, 12, 28, 0, 0, 4, tzinfo=UTC),
            )
        )
        session.commit()

    report_headers = auth_header(reports)
    expected_headers = {
        "content-security-policy": (
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
        ),
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "cache-control": "no-store",
    }

    html = client.get(f"/api/v1/jobs/{job_id}/report?format=html", headers=report_headers)
    assert html.status_code == 200
    assert html.headers["content-type"] == "text/html; charset=utf-8"
    for name, value in expected_headers.items():
        assert html.headers[name] == value
    body = html.text
    assert body.startswith("<!DOCTYPE html>")
    assert "&lt;script&gt;" in body
    assert "<script" not in body.lower()
    assert "&lt;img" in body and "<img" not in body.lower()
    assert 'href="javascript:' not in body.lower()
    assert "Tests that did not run" in body
    assert "missing_trivy_db" in body
    assert "2026-12-28T00:00:05Z" in body
    assert "hostile-rule" in body

    pdf = client.get(f"/api/v1/jobs/{job_id}/report?format=pdf", headers=report_headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.headers["content-disposition"] == f'attachment; filename="report-{job_id}.pdf"'
    for name, value in expected_headers.items():
        assert pdf.headers[name] == value
    assert pdf.content.startswith(b"%PDF-")
    assert b"%%EOF" in pdf.content
    for marker in (b"/JavaScript", b"/JS", b"/URI", b"/OpenAction", b"/Annots", b"/Launch"):
        assert marker not in pdf.content
    assert b"Tests that did not run" in pdf.content
    assert b"missing_trivy_db" in pdf.content

    bad_format = client.get(f"/api/v1/jobs/{job_id}/report?format=xml", headers=report_headers)
    assert bad_format.status_code == 422
    missing = client.get(f"/api/v1/jobs/{uuid.uuid4()}/report", headers=report_headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "job_not_found"

    requested = [
        row for row in _audit_rows(session_factory) if row.event_type == "report.requested"
    ]
    assert [
        (
            row.decision,
            row.reason,
            row.details["format"],
            row.details["findings"],
            row.details["not_run"],
        )
        for row in requested
    ] == [
        ("allow", None, "html", 1, 1),
        ("allow", None, "pdf", 1, 1),
    ]
    assert all(
        row.actor == f"token:{reports.token_id}"
        and row.target_id == "lab-juice-shop"
        and row.details["job_id"] == str(job_id)
        for row in requested
    )
    with session_factory() as session:
        assert verify_audit_chain(session).ok is True


def test_report_render_failure_returns_500_and_audits_deny(
    client: TestClient,
    make_token: Callable[..., IssuedToken],
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reports = make_token(("reports:read",), name="reports")
    writer = make_token(ALL_SCOPES, name="writer")
    job = _create_job(client, auth_header(writer)).json()["job"]

    def _boom(_context: Any) -> bytes:
        raise RuntimeError("renderer exploded")

    monkeypatch.setattr("appsec_platform.api.jobs.render_pdf", _boom)
    response = client.get(
        f"/api/v1/jobs/{job['id']}/report?format=pdf", headers=auth_header(reports)
    )
    assert response.status_code == 500
    assert response.json()["error"] == {
        "code": "report_render_failed",
        "message": "report rendering failed",
    }
    denied = [
        row
        for row in _audit_rows(session_factory)
        if row.event_type == "report.requested" and row.decision == "deny"
    ]
    assert len(denied) == 1
    assert denied[0].reason == "render_failed"
    assert denied[0].details == {"job_id": job["id"], "format": "pdf"}
    with session_factory() as session:
        assert verify_audit_chain(session).ok is True


def test_findings_endpoint_and_job_detail_use_deduplicated_findings(
    settings: Settings,
    session_factory: sessionmaker[Session],
    make_token: Callable[..., IssuedToken],
) -> None:
    alias_settings = settings.model_copy(
        update={"rule_aliases_path": ROOT / "tests/fixtures/dedup/aliases.yaml"}
    )
    app = create_app(settings=alias_settings, session_factory=session_factory)
    issued = make_token(ALL_SCOPES, name="writer")
    headers = auth_header(issued)
    with TestClient(app) as local_client:
        body = _create_job(local_client, headers, scanners=["semgrep"]).json()
        job_id = uuid.UUID(body["job"]["id"])
        run_id = uuid.UUID(body["runs"][0]["id"])
        rows = json.loads(
            (ROOT / "tests/fixtures/dedup/duplicate_findings.json").read_text(encoding="utf-8")
        )
        with session_factory() as session:
            for index, row in enumerate(rows):
                session.add(
                    Finding(
                        id=uuid.UUID(row["id"]),
                        job_id=job_id,
                        scan_run_id=run_id,
                        fingerprint=row["fingerprint"],
                        title=row["title"],
                        description=row["description"],
                        severity=row["severity"],
                        confidence=row["confidence"],
                        cwe=row["cwe"],
                        owasp=row["owasp"],
                        cvss=row["cvss"],
                        target=row["target"],
                        location=row["location"],
                        evidence=row["evidence"],
                        remediation=row["remediation"],
                        references=row["references"],
                        sources=row["sources"],
                        created_at=datetime(2026, 12, 28, 0, 0, index, tzinfo=UTC),
                    )
                )
            session.commit()

        detail = local_client.get(f"/api/v1/jobs/{job_id}", headers=headers)
        assert detail.status_code == 200
        assert detail.json()["findings_count"] == 1
        findings = local_client.get(f"/api/v1/jobs/{job_id}/findings", headers=headers)
        assert findings.status_code == 200
        merged = findings.json()["findings"]
        assert len(merged) == 1
        assert list(VALIDATOR.iter_errors(merged[0])) == []
        assert merged[0]["id"] == rows[0]["id"]
        assert [source["tool"] for source in merged[0]["sources"]] == ["zap", "nuclei"]
        assert {source["finding_id"] for source in merged[0]["sources"]} == {rows[0]["id"]}
        assert merged[0]["severity"] == "high"
        assert merged[0]["cwe"] == [79, 80]
        assert merged[0]["owasp"] == [
            {"framework": "owasp-top10-2025", "id": "A05", "name": "Injection"}
        ]
        report = local_client.get(f"/api/v1/jobs/{job_id}/report?format=html", headers=headers)
        assert report.status_code == 200
        assert "Findings: <strong>1</strong> deduplicated" in report.text
        assert "raw rows: 2" in report.text
        assert "cross-site-scripting" in report.text and "xss-reflected" in report.text


def test_findings_endpoint_shapes_rows_as_schema_documents(
    client: TestClient,
    writer_token: IssuedToken,
    session_factory: sessionmaker[Session],
) -> None:
    headers = auth_header(writer_token)
    body = _create_job(client, headers, scanners=["semgrep"]).json()
    job_id = uuid.UUID(body["job"]["id"])
    run_id = uuid.UUID(body["runs"][0]["id"])
    fixture = json.loads((ROOT / "tests/fixtures/findings/valid_file.json").read_text())
    with session_factory() as session:
        session.add(
            Finding(
                id=uuid.UUID(fixture["id"]),
                job_id=job_id,
                scan_run_id=run_id,
                fingerprint=fixture["fingerprint"],
                title=fixture["title"],
                description=fixture["description"],
                severity=fixture["severity"],
                confidence=fixture["confidence"],
                cwe=fixture["cwe"],
                owasp=fixture["owasp"],
                cvss=fixture["cvss"],
                target=fixture["target"],
                location=fixture["location"],
                evidence=fixture["evidence"],
                remediation=fixture["remediation"],
                references=fixture["references"],
                sources=fixture["sources"],
                created_at=datetime(2026, 12, 26, 8, 0, tzinfo=UTC),
            )
        )
        session.commit()
    response = client.get(f"/api/v1/jobs/{job_id}/findings", headers=headers)
    assert response.status_code == 200
    findings = response.json()["findings"]
    assert len(findings) == 1
    assert findings[0]["schema_version"] == "1.0"
    assert findings[0]["id"] == fixture["id"]
    assert findings[0]["created_at"] == "2026-12-26T08:00:00Z"
    assert list(VALIDATOR.iter_errors(findings[0])) == []
