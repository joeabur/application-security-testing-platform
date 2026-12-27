"""Loader for config/scanners.yaml (pinned images, versions, timeouts)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

DIGEST_IMAGE_RE = re.compile(r"^[\w./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$")
ScannerName = Literal["semgrep", "trivy"]


class ScannerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    image: str
    tool_version: str = Field(min_length=1)
    profile: str = Field(default="default")
    timeout_seconds: int = Field(gt=0, le=3600)
    rules_file: str | None = None
    cache_subdir: str | None = None

    @field_validator("image")
    @classmethod
    def _pinned(cls, value: str) -> str:
        if not DIGEST_IMAGE_RE.match(value):
            raise ValueError("scanner image must be pinned by sha256 digest")
        return value


class ScannersConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    scanners: dict[ScannerName, ScannerConfig]


def load_scanners_config(path: str | Path) -> ScannersConfig:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return ScannersConfig.model_validate(raw)
