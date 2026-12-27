"""Operator CLI: token management and audit-chain verification.

Usage:
    uv run python -m appsec_platform.cli create-token --name analyst \
        --scopes jobs:read jobs:write reports:read
    uv run python -m appsec_platform.cli revoke-token --token-id <id>
    uv run python -m appsec_platform.cli verify-audit
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime

from appsec_platform.audit.service import append_audit_event, verify_audit_chain
from appsec_platform.core.config import Settings
from appsec_platform.core.security import issue_token, validate_scopes
from appsec_platform.db.models import ApiToken
from appsec_platform.db.session import create_db_engine, create_session_factory


def _settings(args: argparse.Namespace) -> Settings:
    if getattr(args, "database_url", None):
        return Settings(database_url=args.database_url)
    return Settings()


def _split_scopes(values: Sequence[str]) -> list[str]:
    raw: list[str] = []
    for value in values:
        raw.extend(part.strip() for part in value.split(",") if part.strip())
    return raw


def cmd_create_token(args: argparse.Namespace) -> int:
    try:
        scopes = validate_scopes(_split_scopes(args.scopes))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    name = args.name.strip()
    if not name or len(name) > 100:
        print("error: --name must be 1..100 characters", file=sys.stderr)
        return 2
    settings = _settings(args)
    engine = create_db_engine(settings)
    try:
        factory = create_session_factory(engine)
        issued = issue_token()
        with factory() as session:
            session.add(
                ApiToken(
                    id=issued.token_id,
                    name=name,
                    token_hash=issued.token_hash,
                    scopes=scopes,
                    created_at=datetime.now(UTC),
                )
            )
            append_audit_event(
                session,
                actor="cli",
                event_type="token.created",
                decision="allow",
                details={"token_id": issued.token_id, "name": name, "scopes": scopes},
            )
            session.commit()
    finally:
        engine.dispose()
    # The plaintext token is printed once and never stored.
    print(
        json.dumps(
            {
                "token_id": issued.token_id,
                "name": name,
                "scopes": scopes,
                "token": issued.token,
            }
        )
    )
    return 0


def cmd_revoke_token(args: argparse.Namespace) -> int:
    settings = _settings(args)
    engine = create_db_engine(settings)
    try:
        factory = create_session_factory(engine)
        with factory() as session:
            row = session.get(ApiToken, args.token_id)
            if row is None:
                print(f"error: token {args.token_id!r} not found", file=sys.stderr)
                return 1
            if row.revoked_at is None:
                row.revoked_at = datetime.now(UTC)
                append_audit_event(
                    session,
                    actor="cli",
                    event_type="token.revoked",
                    decision="deny",
                    details={"token_id": row.id},
                )
                session.commit()
    finally:
        engine.dispose()
    print(json.dumps({"token_id": args.token_id, "revoked": True}))
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    settings = _settings(args)
    engine = create_db_engine(settings)
    try:
        factory = create_session_factory(engine)
        with factory() as session:
            result = verify_audit_chain(session)
    finally:
        engine.dispose()
    print(
        json.dumps(
            {
                "ok": result.ok,
                "checked": result.checked,
                "first_invalid_index": result.first_invalid_index,
                "reason": result.reason,
                "detail": result.detail,
            }
        )
    )
    return 0 if result.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="appsec_platform.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-token", help="create an API token (printed once)")
    create.add_argument("--name", required=True)
    create.add_argument("--scopes", nargs="+", required=True)
    create.add_argument("--database-url", default=None)
    create.set_defaults(func=cmd_create_token)

    revoke = sub.add_parser("revoke-token", help="revoke an API token")
    revoke.add_argument("--token-id", required=True)
    revoke.add_argument("--database-url", default=None)
    revoke.set_defaults(func=cmd_revoke_token)

    verify = sub.add_parser("verify-audit", help="verify the audit_events hash chain")
    verify.add_argument("--database-url", default=None)
    verify.set_defaults(func=cmd_verify_audit)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func: object = args.func
    if not callable(func):
        parser.error("no command")
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
