"""Strict request/response Pydantic models for the v1 API."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from appsec_platform.scanners.config import ScannerName

_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")


class CreateJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    scanners: list[ScannerName] | None = None
    upload_id: uuid.UUID | None = None
    idempotency_key: str | None = Field(default=None, max_length=200)

    @field_validator("scanners")
    @classmethod
    def _unique_scanners(cls, value: list[ScannerName] | None) -> list[ScannerName] | None:
        if value is not None and len(value) != len(set(value)):
            raise ValueError("scanners must be unique")
        return value

    @field_validator("idempotency_key")
    @classmethod
    def _safe_idempotency_key(cls, value: str | None) -> str | None:
        if value is not None and not _IDEMPOTENCY_RE.match(value):
            raise ValueError(
                "idempotency_key may contain only letters, digits, '.', '_', ':' and '-'"
            )
        return value


class CancelJobResponse(BaseModel):
    job: dict[str, Any]


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.isoformat().replace("+00:00", "Z")
