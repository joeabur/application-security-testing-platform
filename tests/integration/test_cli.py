"""CLI tests (create-token, revoke-token, verify-audit) against real PostgreSQL."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.core.security import parse_token_id
from appsec_platform.db.models import ApiToken, AuditEvent

ROOT = Path(__file__).resolve().parents[2]


def _run_cli(*args: str, database_url: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ}
    env.pop("APPSEC_DATABASE_URL", None)
    return subprocess.run(
        [sys.executable, "-m", "appsec_platform.cli", *args, "--database-url", database_url],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_create_token_prints_token_once_and_stores_only_hash(
    database_url: str, session_factory: sessionmaker[Session]
) -> None:
    result = _run_cli(
        "create-token",
        "--name",
        "analyst",
        "--scopes",
        "jobs:read,jobs:write",
        "reports:read",
        database_url=database_url,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert set(payload) == {"token_id", "name", "scopes", "token"}
    assert payload["name"] == "analyst"
    assert payload["scopes"] == ["jobs:read", "jobs:write", "reports:read"]
    assert parse_token_id(payload["token"]) == payload["token_id"]
    assert result.stdout.count(payload["token"]) == 1

    with session_factory() as session:
        row = session.get(ApiToken, payload["token_id"])
        assert row is not None
        assert row.name == "analyst"
        assert row.scopes == ["jobs:read", "jobs:write", "reports:read"]
        assert row.token_hash.startswith("$argon2id$")
        assert payload["token"] not in row.token_hash
        assert row.revoked_at is None
        events = session.execute(select(AuditEvent)).scalars().all()
        assert [(e.actor, e.event_type) for e in events] == [("cli", "token.created")]
        assert payload["token"] not in json.dumps(events[0].details)
        assert "token_hash" not in events[0].details


def test_create_token_rejects_unknown_scope(
    database_url: str, session_factory: sessionmaker[Session]
) -> None:
    result = _run_cli(
        "create-token", "--name", "bad", "--scopes", "admin", database_url=database_url
    )
    assert result.returncode == 2
    assert "unknown scopes" in result.stderr
    assert result.stdout == ""
    with session_factory() as session:
        assert session.execute(select(ApiToken)).scalars().all() == []
        assert session.execute(select(AuditEvent)).scalars().all() == []


def test_create_token_rejects_empty_scope_list(database_url: str) -> None:
    result = _run_cli("create-token", "--name", "bad", "--scopes", ",", database_url=database_url)
    assert result.returncode == 2


def test_revoke_token_and_verify_audit(
    database_url: str, session_factory: sessionmaker[Session]
) -> None:
    created = json.loads(
        _run_cli(
            "create-token", "--name", "temp", "--scopes", "jobs:read", database_url=database_url
        ).stdout
    )
    token_id = created["token_id"]

    verify = _run_cli("verify-audit", database_url=database_url)
    assert verify.returncode == 0
    verify_payload = json.loads(verify.stdout)
    assert verify_payload["ok"] is True
    assert verify_payload["checked"] == 1

    revoke = _run_cli("revoke-token", "--token-id", token_id, database_url=database_url)
    assert revoke.returncode == 0
    assert json.loads(revoke.stdout) == {"token_id": token_id, "revoked": True}

    with session_factory() as session:
        row = session.get(ApiToken, token_id)
        assert row is not None and row.revoked_at is not None
        events = session.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars().all()
        assert [e.event_type for e in events] == ["token.created", "token.revoked"]

    verify_again = _run_cli("verify-audit", database_url=database_url)
    assert verify_again.returncode == 0
    assert json.loads(verify_again.stdout)["checked"] == 2


def test_revoke_unknown_token_fails(database_url: str) -> None:
    result = _run_cli("revoke-token", "--token-id", "0123456789abcdef", database_url=database_url)
    assert result.returncode == 1
    assert "not found" in result.stderr
