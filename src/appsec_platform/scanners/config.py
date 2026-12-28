"""Loader for config/scanners.yaml (pinned images, versions, timeouts)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DIGEST_IMAGE_RE = re.compile(r"^[\w./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$")
ScannerName = Literal["semgrep", "trivy", "zap", "nuclei", "bola"]

# Static scanners operate on the uploaded source archive; dynamic scanners
# test the allowlisted target URL and do not need an upload.
STATIC_SCANNERS: frozenset[str] = frozenset({"semgrep", "trivy"})
DYNAMIC_SCANNERS: frozenset[str] = frozenset({"zap", "nuclei", "bola"})


class ScannerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    image: str
    tool_version: str = Field(min_length=1)
    profile: str = Field(default="default")
    timeout_seconds: int = Field(gt=0, le=3600)
    rules_file: str | None = None
    cache_subdir: str | None = None
    templates_allowlist: str | None = None

    @field_validator("image")
    @classmethod
    def _pinned(cls, value: str) -> str:
        if not DIGEST_IMAGE_RE.match(value):
            raise ValueError("scanner image must be pinned by sha256 digest")
        return value


def _default_scanner_names() -> list[ScannerName]:
    return ["semgrep", "trivy"]


class ScannersConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    # Scanners used when a job request omits ``scanners``.
    default_scanners: list[ScannerName] = Field(default_factory=_default_scanner_names)
    scanners: dict[ScannerName, ScannerConfig]

    @model_validator(mode="after")
    def _defaults_are_configured(self) -> ScannersConfig:
        if not self.default_scanners:
            raise ValueError("default_scanners must not be empty")
        if len(self.default_scanners) != len(set(self.default_scanners)):
            raise ValueError("default_scanners must be unique")
        missing = [name for name in self.default_scanners if name not in self.scanners]
        if missing:
            raise ValueError(f"default_scanners not configured: {missing}")
        return self


def load_scanners_config(path: str | Path) -> ScannersConfig:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return ScannersConfig.model_validate(raw)
