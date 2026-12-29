"""Bearer-token authentication, scope checks and audit helpers for the API."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session

from appsec_platform.api.errors import ApiError
from appsec_platform.audit.service import append_audit_event
from appsec_platform.core.security import parse_token_id, verify_token
from appsec_platform.db.models import ApiToken
from appsec_platform.db.session import session_dependency

_NO_STORE = {"Cache-Control": "no-store"}


@dataclass(frozen=True)
class Principal:
    token_id: str
    scopes: frozenset[str]


def utcnow() -> datetime:
    return datetime.now(UTC)


def audit(
    session: Session,
    *,
    actor: str,
    event_type: str,
    decision: str | None = None,
    target_id: str | None = None,
    reason: str | None = None,
    request_hash: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append an audit event in the caller's transaction (caller commits)."""
    append_audit_event(
        session,
        actor=actor,
        event_type=event_type,
        decision=decision,
        target_id=target_id,
        reason=reason,
        request_hash=request_hash,
        details=details,
    )


def _unauthorized(session: Session, *, reason: str, actor: str = "anonymous") -> ApiError:
    session.rollback()
    audit(session, actor=actor, event_type="auth.failure", decision="deny", reason=reason)
    session.commit()
    return ApiError(
        401,
        "unauthorized",
        "missing or invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def authenticate(request: Request, authorization: str | None, session: Session) -> Principal:
    """Validate the Authorization header, rate-limit and audit the attempt."""
    limiter = request.app.state.limiter
    if not authorization:
        raise _unauthorized(session, reason="missing_authorization")
    scheme, _, raw = authorization.partition(" ")
    if scheme.lower() != "bearer" or not raw.strip():
        raise _unauthorized(session, reason="malformed_authorization")
    raw_token = raw.strip()
    if " " in raw_token or "\t" in raw_token:
        raise _unauthorized(session, reason="malformed_authorization")
    token_id = parse_token_id(raw_token)
    if token_id is None:
        raise _unauthorized(session, reason="malformed_token")

    token_row = session.get(ApiToken, token_id)
    if (
        token_row is None
        or token_row.revoked_at is not None
        or not verify_token(token_row.token_hash, raw_token)
    ):
        client_key = request.client.host if request.client else "unknown"
        retry_after = limiter.check_invalid(client_key)
        if retry_after is not None:
            session.rollback()
            audit(
                session,
                actor=f"token:{token_id}",
                event_type="auth.rate_limited",
                decision="deny",
                reason="invalid_auth_rate_limit",
            )
            session.commit()
            raise ApiError(
                429,
                "rate_limited",
                "authentication failure rate limit exceeded",
                headers={"Retry-After": str(int(retry_after)), **_NO_STORE},
            )
        raise _unauthorized(session, reason="invalid_token", actor=f"token:{token_id}")

    retry_after = limiter.check_token(token_id)
    if retry_after is not None:
        session.rollback()
        audit(
            session,
            actor=f"token:{token_id}",
            event_type="auth.rate_limited",
            decision="deny",
            reason="token_rate_limit",
        )
        session.commit()
        raise ApiError(
            429,
            "rate_limited",
            "token rate limit exceeded",
            headers={"Retry-After": str(int(retry_after)), **_NO_STORE},
        )

    principal = Principal(token_id=token_row.id, scopes=frozenset(token_row.scopes))
    token_row.last_used_at = utcnow()
    audit(
        session,
        actor=f"token:{token_id}",
        event_type="auth.success",
        decision="allow",
        details={"scopes": sorted(principal.scopes)},
    )
    session.commit()
    return principal


def get_principal(
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    authorization: Annotated[str | None, Header()] = None,
) -> Principal:
    return authenticate(request, authorization, session)


def require_scope(scope: str) -> Callable[..., Principal]:
    def _dependency(
        request: Request,
        session: Annotated[Session, Depends(session_dependency)],
        authorization: Annotated[str | None, Header()] = None,
    ) -> Principal:
        principal = authenticate(request, authorization, session)
        if scope not in principal.scopes:
            session.rollback()
            audit(
                session,
                actor=f"token:{principal.token_id}",
                event_type="authz.denied",
                decision="deny",
                reason="insufficient_scope",
                details={"required_scope": scope},
            )
            session.commit()
            raise ApiError(403, "insufficient_scope", f"token lacks scope {scope}")
        return principal

    return _dependency


def ensure_target_rate_limit(
    request: Request,
    session: Session,
    *,
    principal: Principal,
    target_id: str,
) -> None:
    retry_after = request.app.state.limiter.check_target(target_id)
    if retry_after is None:
        return
    audit(
        session,
        actor=f"token:{principal.token_id}",
        event_type="job.rate_limited",
        decision="deny",
        target_id=target_id,
        reason="target_rate_limit",
    )
    session.commit()
    raise ApiError(
        429,
        "rate_limited",
        "target rate limit exceeded",
        headers={"Retry-After": str(int(retry_after)), **_NO_STORE},
    )
