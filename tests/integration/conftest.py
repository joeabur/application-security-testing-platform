"""Shared fixtures for PostgreSQL integration tests.

Starts one throw-away PostgreSQL 17 container (pinned by digest) per test session,
then creates a fresh database + runs Alembic migrations per test so tests are
fully isolated (the audit table is append-only and cannot be truncated).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.api.app import create_app
from appsec_platform.core.config import Settings
from appsec_platform.core.security import IssuedToken, issue_token
from appsec_platform.db.models import ApiToken
from appsec_platform.db.session import create_db_engine, create_session_factory
from tests.integration.helpers import ALL_SCOPES

ROOT = Path(__file__).resolve().parents[2]
POSTGRES_IMAGE = (
    "postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
)
PG_USER = "appsec"
PG_PASSWORD = "appsec-test-not-a-real-secret"
PG_ADMIN_DB = "appsec_test"


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    result = subprocess.run(["docker", "info"], capture_output=True, check=False)
    return result.returncode == 0


@dataclass(frozen=True)
class PgServer:
    container: str
    host: str
    port: int

    def url_for(self, db_name: str) -> str:
        return f"postgresql+psycopg://{PG_USER}:{PG_PASSWORD}@{self.host}:{self.port}/{db_name}"


def _wait_for_postgres(container: str, timeout: float = 90.0) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        probe = subprocess.run(
            # pg_isready default socket path inside the official image
            # Local socket inside the container uses the image's local trust auth.
            ["docker", "exec", container, "pg_isready", "-U", PG_USER, "-d", PG_ADMIN_DB],
            capture_output=True,
            text=True,
            check=False,
        )
        last = (probe.stdout + probe.stderr).strip()
        if probe.returncode == 0:
            # Ensure the init script has finished (the entrypoint restarts the server once).
            ready = subprocess.run(
                [
                    "docker",
                    "exec",
                    container,
                    "psql",
                    "-U",
                    PG_USER,
                    "-d",
                    PG_ADMIN_DB,
                    "-tAc",
                    "SELECT 1",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if ready.returncode == 0 and ready.stdout.strip() == "1":
                return
            last = (ready.stdout + ready.stderr).strip()
        time.sleep(0.5)
    raise RuntimeError(f"PostgreSQL container {container} did not become ready: {last}")


@pytest.fixture(scope="session")
def pg_server() -> Iterator[PgServer]:
    if not docker_ready():
        pytest.skip("NOT_ASSESSED: Docker is required for PostgreSQL integration tests")
    name = f"appsec-test-pg-{uuid.uuid4().hex[:8]}"
    env = {
        **os.environ,
        "PGPASSWORD": PG_PASSWORD,
    }
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-e",
            f"POSTGRES_USER={PG_USER}",
            "-e",
            f"POSTGRES_PASSWORD={PG_PASSWORD}",
            "-e",
            f"POSTGRES_DB={PG_ADMIN_DB}",
            "-p",
            "127.0.0.1::5432",
            POSTGRES_IMAGE,
        ],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    try:
        _wait_for_postgres(name)
        port_output = subprocess.run(
            ["docker", "port", name, "5432/tcp"],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        ).stdout.strip()
        # e.g. "127.0.0.1:52345"
        host, _, port_text = port_output.rpartition(":")
        assert port_text.isdigit(), port_output
        yield PgServer(container=name, host=host or "127.0.0.1", port=int(port_text))
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False, env=env)


@pytest.fixture
def database_url(pg_server: PgServer) -> Iterator[str]:
    """A fresh database migrated with `alembic upgrade head` for each test."""
    db_name = f"appsec_test_{uuid.uuid4().hex[:12]}"
    admin_url = pg_server.url_for(PG_ADMIN_DB)
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as connection:
        connection.execute(text(f'CREATE DATABASE "{db_name}"'))
    url = pg_server.url_for(db_name)
    env = {**os.environ, "APPSEC_DATABASE_URL": url}
    migration = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if migration.returncode != 0:
        with admin_engine.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin_engine.dispose()
        raise AssertionError(f"alembic upgrade failed:\n{migration.stdout}\n{migration.stderr}")
    try:
        yield url
    finally:
        with admin_engine.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin_engine.dispose()


@pytest.fixture
def settings(database_url: str, tmp_path: Path) -> Settings:
    return Settings(
        database_url=database_url,
        data_dir=tmp_path / "data",
        allowlist_path=ROOT / "config/allowlist.yaml",
        scanners_config_path=ROOT / "config/scanners.yaml",
        rules_dir=ROOT / "rules/semgrep",
        redaction_config_path=ROOT / "config/redaction.yaml",
        bola_config_path=ROOT / "config/bola_crapi.yaml",
        rule_aliases_path=ROOT / "policy/rule_aliases.yaml",
        owasp_map_path=ROOT / "policy/owasp_map.yaml",
        worker_poll_interval_seconds=0.01,
    )


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    eng = create_db_engine(settings)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture
def session_factory(engine: Engine) -> sessionmaker[Session]:
    return create_session_factory(engine)


@pytest.fixture
def app(settings: Settings, session_factory: sessionmaker[Session]):
    return create_app(settings=settings, session_factory=session_factory)


@pytest.fixture
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def make_token(
    session_factory: sessionmaker[Session],
) -> Callable[..., IssuedToken]:
    from datetime import UTC, datetime

    def _make(
        scopes: tuple[str, ...] = ALL_SCOPES,
        *,
        name: str = "test-token",
        revoked: bool = False,
    ) -> IssuedToken:
        issued = issue_token()
        with session_factory() as session:
            session.add(
                ApiToken(
                    id=issued.token_id,
                    name=name,
                    token_hash=issued.token_hash,
                    scopes=list(scopes),
                    created_at=datetime.now(UTC),
                    revoked_at=datetime.now(UTC) if revoked else None,
                )
            )
            session.commit()
        return issued

    return _make


@pytest.fixture
def writer_token(make_token: Callable[..., IssuedToken]) -> IssuedToken:
    return make_token(ALL_SCOPES, name="writer")
