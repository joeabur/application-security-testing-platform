"""Real end-to-end worker test: PostgreSQL + API + digest-pinned Semgrep/Trivy containers.

Needs Docker, the lab ``appsec-scan-net`` network from ``scripts/lab_up.sh`` and
the offline Trivy DB from ``scripts/fetch_trivy_db.sh --apply``. If any of
those is missing the test is skipped with ``NOT_ASSESSED:`` (a skip is never a
pass). No fake executor or fake runner is used here.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.audit.service import verify_audit_chain
from appsec_platform.core.config import Settings
from appsec_platform.core.security import IssuedToken
from appsec_platform.db.models import Job
from appsec_platform.jobs.worker import Worker
from tests.integration.helpers import auth_header

pytestmark = [pytest.mark.lab]

ROOT = Path(__file__).resolve().parents[2]
UPLOAD_FIXTURES = ROOT / "tests/fixtures/uploads"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=False)


@pytest.fixture
def settings(database_url: str) -> Iterator[Settings]:
    """Keep bind-mounted data under the repo so the Docker VM can see it.

    Colima only shares the home directory with the VM; pytest's default
    ``tmp_path`` (under /private/var/folders) is invisible inside the VM, which
    makes the bind-mounted /src look empty and /out read-only. Real scanner
    containers therefore get a short-lived repo-local data dir under the
    gitignored data/ directory, with the offline Trivy cache linked in.
    """
    data_dir = ROOT / "data" / f"pytest-real-worker-{uuid.uuid4().hex[:12]}"
    data_dir.mkdir(parents=True)
    try:
        source_cache = ROOT / "data/trivy-cache"
        if source_cache.is_dir():
            (data_dir / "trivy-cache").symlink_to(source_cache, target_is_directory=True)
        yield Settings(
            database_url=database_url,
            data_dir=data_dir,
            allowlist_path=ROOT / "config/allowlist.yaml",
            scanners_config_path=ROOT / "config/scanners.yaml",
            rules_dir=ROOT / "rules/semgrep",
            worker_poll_interval_seconds=0.01,
        )
    finally:
        shutil.rmtree(data_dir, ignore_errors=True)


def _require_real_lab(settings: Settings) -> None:
    if _docker("network", "inspect", "appsec-scan-net").returncode != 0:
        pytest.skip("NOT_ASSESSED: appsec-scan-net is missing; run scripts/lab_up.sh")
    proxy = _docker("inspect", "--format", "{{.State.Status}}", "appsec-egress-proxy")
    if proxy.returncode != 0 or proxy.stdout.strip() != "running":
        pytest.skip("NOT_ASSESSED: egress proxy container is not running; run scripts/lab_up.sh")
    if (
        not (ROOT / "data/trivy-cache/db/trivy.db").is_file()
        or not (settings.data_dir / "trivy-cache/db/trivy.db").is_file()
    ):
        pytest.skip("NOT_ASSESSED: offline Trivy DB missing; run scripts/fetch_trivy_db.sh --apply")


def _run_job(
    client: TestClient,
    headers: dict[str, str],
    settings: Settings,
    session_factory: sessionmaker[Session],
    fixture_name: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    upload = client.post(
        "/api/v1/uploads",
        headers=headers,
        files={
            "file": (fixture_name, (UPLOAD_FIXTURES / fixture_name).read_bytes(), "application/zip")
        },
    )
    assert upload.status_code == 201, upload.text
    created = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={
            "target_id": "lab-juice-shop",
            "upload_id": upload.json()["upload_id"],
            "scanners": ["semgrep", "trivy"],
        },
    )
    assert created.status_code == 201, created.text
    job_id = uuid.UUID(created.json()["job"]["id"])

    worker = Worker(settings, session_factory)  # real DockerScannerExecutor + run_command
    assert worker.claim_next_job() == job_id
    worker.execute_job(job_id)

    detail = client.get(f"/api/v1/jobs/{job_id}", headers=headers)
    assert detail.status_code == 200
    findings = client.get(f"/api/v1/jobs/{job_id}/findings", headers=headers)
    assert findings.status_code == 200
    with session_factory() as session:
        job_row = session.get(Job, job_id)
        assert job_row is not None
        assert verify_audit_chain(session).ok is True
    return detail.json(), findings.json()


def test_real_semgrep_finds_shell_true_and_real_trivy_passes_good_zip(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    _require_real_lab(settings)
    detail, findings_body = _run_job(
        client, auth_header(writer_token), settings, session_factory, "good.zip"
    )

    assert detail["job"]["status"] == "completed"
    runs = {run["scanner"]: run for run in detail["runs"]}
    semgrep = runs["semgrep"]
    trivy = runs["trivy"]
    assert semgrep["status"] == "completed"
    assert semgrep["exit_code"] == 1
    assert semgrep["reason"] == "1 finding(s)"
    assert semgrep["tool_version"] == "1.189.0"
    assert semgrep["image_ref"].startswith("semgrep/semgrep@sha256:")
    assert trivy["status"] == "completed"
    assert trivy["exit_code"] == 0
    assert trivy["reason"] == "no vulnerable packages found"
    assert trivy["tool_version"] == "0.77.0"
    assert trivy["image_ref"].startswith("aquasec/trivy@sha256:")

    checks = {check["check_key"]: check for check in detail["checks"]}
    assert checks["semgrep:default"]["status"] == "FAIL"
    assert checks["semgrep:default"]["reason"] == "1 finding(s)"
    assert checks["trivy:default"]["status"] == "PASS"
    assert detail["findings_count"] == 1

    findings = findings_body["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert list(VALIDATOR.iter_errors(finding)) == []
    assert finding["title"] == "python-subprocess-shell-true"
    assert finding["severity"] == "high"
    assert finding["location"] == {"kind": "file", "file_path": "app.py", "line": 4, "column": 12}
    assert finding["sources"][0]["tool"] == "semgrep"
    assert finding["sources"][0]["scan_run_id"] == semgrep["id"]
    assert finding["sources"][0]["finding_id"] == finding["id"]

    # Raw artefacts are kept per run and the containers were cleaned up.
    for scanner, output_name in (("semgrep", "semgrep.json"), ("trivy", "trivy.json")):
        run_dir = settings.data_dir / "runs" / runs[scanner]["id"]
        assert (run_dir / output_name).is_file()
        assert (run_dir / "stdout.log").is_file()
        assert (run_dir / "stderr.log").is_file()
        leftover = _docker("inspect", f"appsec-scan-{runs[scanner]['id']}")
        assert leftover.returncode != 0, "scanner container was not removed"


def test_real_trivy_reports_vulnerable_dependencies(
    client: TestClient,
    writer_token: IssuedToken,
    settings: Settings,
    session_factory: sessionmaker[Session],
) -> None:
    _require_real_lab(settings)
    detail, findings_body = _run_job(
        client,
        auth_header(writer_token),
        settings,
        session_factory,
        "vulnerable_dependencies.zip",
    )

    assert detail["job"]["status"] == "completed"
    runs = {run["scanner"]: run for run in detail["runs"]}
    assert runs["semgrep"]["status"] == "completed"
    assert runs["semgrep"]["exit_code"] == 0
    assert runs["trivy"]["status"] == "completed"
    assert runs["trivy"]["exit_code"] == 0
    assert runs["trivy"]["tool_version"] == "0.77.0"

    checks = {check["check_key"]: check for check in detail["checks"]}
    assert checks["semgrep:default"]["status"] == "PASS"
    assert checks["trivy:default"]["status"] == "FAIL"
    assert detail["findings_count"] == 54

    findings = findings_body["findings"]
    assert len(findings) == 54
    for finding in findings:
        assert list(VALIDATOR.iter_errors(finding)) == []
        assert finding["sources"][0]["tool"] == "trivy"
        assert finding["sources"][0]["scan_run_id"] == runs["trivy"]["id"]
    titles = {finding["title"] for finding in findings}
    assert any("CVE-2019-14234" in title and "django" in title for title in titles)
    package = next(
        finding["location"]["package"]
        for finding in findings
        if "CVE-2019-14234" in finding["title"]
        and finding["location"]["package"]["name"] == "django"
    )
    assert package == {
        "ecosystem": "pip",
        "name": "django",
        "version": "2.2.0",
        "fixed_version": "1.11.23, 2.1.11, 2.2.4",
    }
