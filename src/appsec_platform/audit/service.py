"""Append-only, hash-chained audit log stored in PostgreSQL.

The ``audit_events`` table has a trigger that rejects UPDATE and DELETE (and
TRUNCATE). Each row's ``entry_hash`` covers the previous row's hash and the
canonical JSON of the event fields, so edits made by bypassing the trigger
(e.g. a superuser disabling it) are still detectable via
:func:`verify_audit_chain`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from appsec_platform.audit.chain import (
    GENESIS_HASH,
    ChainVerification,
    compute_entry_hash,
    verify_chain,
)
from appsec_platform.db.models import AuditEvent

# Constant key for pg_advisory_xact_lock so concurrent appends serialize and the
# hash chain never forks.
_AUDIT_LOCK_KEY = 0x4150_5053_4543  # "APPSEC"


def append_audit_event(
    session: Session,
    *,
    actor: str,
    event_type: str,
    target_id: str | None = None,
    decision: str | None = None,
    reason: str | None = None,
    request_hash: str | None = None,
    details: dict[str, Any] | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    """Append one chained audit event inside the caller's transaction."""
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _AUDIT_LOCK_KEY})
    last_hash = session.execute(
        select(AuditEvent.entry_hash).order_by(AuditEvent.seq.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_hash or GENESIS_HASH
    ts = (timestamp or datetime.now(UTC)).astimezone(UTC)
    details_value = details or {}
    payload: dict[str, Any] = {
        "timestamp": ts.isoformat(),
        "actor": actor,
        "event_type": event_type,
        "target_id": target_id,
        "decision": decision,
        "reason": reason,
        "request_hash": request_hash,
        "details": details_value,
    }
    entry_hash = compute_entry_hash(prev_hash, payload)
    row = AuditEvent(
        timestamp=ts,
        actor=actor,
        event_type=event_type,
        target_id=target_id,
        decision=decision,
        reason=reason,
        request_hash=request_hash,
        details=details_value,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(row)
    session.flush()
    return row


def _row_payload(row: AuditEvent) -> dict[str, Any]:
    return {
        "timestamp": row.timestamp.astimezone(UTC).isoformat(),
        "actor": row.actor,
        "event_type": row.event_type,
        "target_id": row.target_id,
        "decision": row.decision,
        "reason": row.reason,
        "request_hash": row.request_hash,
        "details": row.details,
        "prev_hash": row.prev_hash,
        "entry_hash": row.entry_hash,
    }


def verify_audit_chain(session: Session) -> ChainVerification:
    """Recompute the hash chain over all audit rows in sequence order."""
    rows = session.execute(select(AuditEvent).order_by(AuditEvent.seq.asc())).scalars().all()
    return verify_chain(_row_payload(row) for row in rows)
