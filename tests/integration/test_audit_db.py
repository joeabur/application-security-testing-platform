"""Append-only audit_events trigger and hash-chain verification against PostgreSQL."""

from __future__ import annotations

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.audit.service import append_audit_event, verify_audit_chain
from appsec_platform.db.models import AuditEvent


def _seed(session_factory: sessionmaker[Session]) -> list[int]:
    with session_factory() as session:
        for index in range(3):
            append_audit_event(
                session,
                actor="test",
                event_type="test.event",
                decision="allow",
                reason=f"event-{index}",
                details={"index": index},
            )
        session.commit()
        rows = session.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars().all()
        return [row.seq for row in rows]


def test_empty_chain_is_not_ok(session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        result = verify_audit_chain(session)
    assert result.ok is False
    assert result.reason == "empty_chain"


def test_append_only_chain_verifies(session_factory: sessionmaker[Session]) -> None:
    _seed(session_factory)
    with session_factory() as session:
        result = verify_audit_chain(session)
    assert result.ok is True
    assert result.checked == 3


def test_update_is_rejected_by_trigger(session_factory: sessionmaker[Session]) -> None:
    seqs = _seed(session_factory)
    with session_factory() as session:
        with pytest.raises(DBAPIError) as excinfo:
            session.execute(
                text("UPDATE audit_events SET reason = 'tampered' WHERE seq = :seq"),
                {"seq": seqs[1]},
            )
            session.commit()
        assert "append-only" in str(excinfo.value)


def test_delete_is_rejected_by_trigger(session_factory: sessionmaker[Session]) -> None:
    seqs = _seed(session_factory)
    with session_factory() as session:
        with pytest.raises(DBAPIError) as excinfo:
            session.execute(text("DELETE FROM audit_events WHERE seq = :seq"), {"seq": seqs[0]})
            session.commit()
        assert "append-only" in str(excinfo.value)


def test_truncate_is_rejected_by_trigger(session_factory: sessionmaker[Session]) -> None:
    _seed(session_factory)
    with session_factory() as session:
        with pytest.raises(DBAPIError) as excinfo:
            session.execute(text("TRUNCATE audit_events"))
            session.commit()
        assert "append-only" in str(excinfo.value)


def test_modified_row_is_detected(session_factory: sessionmaker[Session]) -> None:
    seqs = _seed(session_factory)
    with session_factory() as session:
        # Simulate an attacker who can disable triggers (e.g. table owner).
        session.execute(
            text("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
        )
        session.execute(
            text("UPDATE audit_events SET reason = 'tampered' WHERE seq = :seq"),
            {"seq": seqs[1]},
        )
        session.execute(
            text("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
        )
        session.commit()
    with session_factory() as session:
        result = verify_audit_chain(session)
    assert result.ok is False
    assert result.first_invalid_index == 1
    assert result.reason == "entry_hash_mismatch"
    assert result.checked == 1


def test_deleted_row_is_detected(session_factory: sessionmaker[Session]) -> None:
    seqs = _seed(session_factory)
    with session_factory() as session:
        session.execute(
            text("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
        )
        session.execute(text("DELETE FROM audit_events WHERE seq = :seq"), {"seq": seqs[1]})
        session.execute(
            text("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
        )
        session.commit()
    with session_factory() as session:
        result = verify_audit_chain(session)
    assert result.ok is False
    assert result.first_invalid_index == 1
    assert result.reason == "prev_hash_mismatch"


def test_reordered_rows_are_detected(session_factory: sessionmaker[Session]) -> None:
    _seed(session_factory)
    with session_factory() as session:
        rows = session.execute(select(AuditEvent).order_by(AuditEvent.seq.desc())).scalars().all()
        payloads = [
            {
                "timestamp": row.timestamp.isoformat(),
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
            for row in rows
        ]
    from appsec_platform.audit.chain import verify_chain

    result = verify_chain(payloads)
    assert result.ok is False
