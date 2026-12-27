"""Source archive upload endpoint."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Request, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from appsec_platform.api.auth import Principal, audit, require_scope, utcnow
from appsec_platform.api.errors import ApiError
from appsec_platform.core.ids import uuid7_str
from appsec_platform.db.models import Upload
from appsec_platform.db.session import session_dependency
from appsec_platform.jobs.uploads import UploadError, store_upload

router = APIRouter(prefix="/api/v1", tags=["uploads"])

_READ_CHUNK = 1024 * 1024


def _audit_rejection(
    session: Session, principal: Principal, *, reason: str, original_name: str | None
) -> None:
    session.rollback()
    audit(
        session,
        actor=f"token:{principal.token_id}",
        event_type="upload.rejected",
        decision="deny",
        reason=reason,
        details={"original_name": (original_name or "")[:120]},
    )
    session.commit()


@router.post("/uploads", status_code=201)
async def create_upload(
    request: Request,
    session: Annotated[Session, Depends(session_dependency)],
    principal: Annotated[Principal, Depends(require_scope("jobs:write"))],
    file: Annotated[UploadFile, File()],
) -> JSONResponse:
    settings = request.app.state.settings
    chunks: list[bytes] = []
    total = 0
    too_large = False
    while True:
        chunk = await file.read(_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > settings.max_upload_bytes:
            too_large = True
            break
        chunks.append(chunk)
    await file.close()
    if too_large:
        _audit_rejection(session, principal, reason="upload_too_large", original_name=file.filename)
        raise ApiError(413, "upload_too_large", "upload exceeds the size limit")

    data = b"".join(chunks)
    upload_id = uuid.UUID(uuid7_str())
    try:
        stored = store_upload(data, file.filename, upload_id, settings)
    except UploadError as exc:
        _audit_rejection(session, principal, reason=exc.code, original_name=file.filename)
        status = 413 if exc.code in ("upload_too_large", "archive_too_large") else 400
        raise ApiError(status, exc.code, exc.message) from exc

    session.add(
        Upload(
            id=upload_id,
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            original_name=stored.original_name,
            stored_path=stored.stored_path,
            created_at=utcnow(),
        )
    )
    audit(
        session,
        actor=f"token:{principal.token_id}",
        event_type="upload.stored",
        decision="allow",
        details={
            "upload_id": str(upload_id),
            "sha256": stored.sha256,
            "size_bytes": stored.size_bytes,
            "file_count": stored.file_count,
            "extracted_bytes": stored.extracted_bytes,
        },
    )
    session.commit()
    body: dict[str, Any] = {
        "upload_id": str(upload_id),
        "sha256": stored.sha256,
        "size_bytes": stored.size_bytes,
        "original_name": stored.original_name,
        "file_count": stored.file_count,
        "extracted_bytes": stored.extracted_bytes,
    }
    return JSONResponse(status_code=201, content=body)
