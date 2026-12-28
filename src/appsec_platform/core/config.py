"""Application settings loaded from environment variables (prefix APPSEC_)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APPSEC_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    database_url: str = Field(
        default="postgresql+psycopg://appsec:appsec@127.0.0.1:5432/appsec",
        description="SQLAlchemy URL for the platform PostgreSQL database.",
    )
    data_dir: Path = Field(default=Path("data"))
    allowlist_path: Path = Field(default=Path("config/allowlist.yaml"))
    scanners_config_path: Path = Field(default=Path("config/scanners.yaml"))
    rules_dir: Path = Field(default=Path("rules/semgrep"))
    nuclei_templates_dir: Path = Field(default=Path("rules/nuclei"))
    redaction_config_path: Path = Field(default=Path("config/redaction.yaml"))
    bola_config_path: Path = Field(default=Path("config/bola_crapi.yaml"))
    rule_aliases_path: Path = Field(default=Path("policy/rule_aliases.yaml"))
    owasp_map_path: Path = Field(default=Path("policy/owasp_map.yaml"))

    docker_bin: str = Field(default="docker")
    scan_network: str = Field(default="appsec-scan-net")
    proxy_url: str = Field(default="http://egress-proxy:8080")

    max_upload_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    max_extracted_bytes: int = Field(default=100 * 1024 * 1024, gt=0)
    max_upload_files: int = Field(default=2000, gt=0)

    api_token_rate_rps: float = Field(default=20.0, gt=0)
    api_token_rate_burst: int = Field(default=60, gt=0)
    api_target_rate_rps: float = Field(default=10.0, gt=0)
    api_target_rate_burst: int = Field(default=20, gt=0)

    worker_poll_interval_seconds: float = Field(default=1.0, gt=0)

    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    return Settings()
