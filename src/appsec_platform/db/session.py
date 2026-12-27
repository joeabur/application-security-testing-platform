"""Engine and session factory helpers."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.core.config import Settings


def create_db_engine(settings: Settings) -> Engine:
    return create_engine(settings.database_url, pool_pre_ping=True, future=True)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def session_dependency(request: Request) -> Iterator[Session]:
    """FastAPI dependency yielding one session per request."""
    factory: sessionmaker[Session] = request.app.state.session_factory
    with factory() as session:
        yield session
