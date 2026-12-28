"""Loader for config/bola_crapi.yaml (endpoints and env-var names only, no secrets)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_OBJECT_PLACEHOLDER = "{object_id}"


def _validate_endpoint(value: str, *, placeholder: str | None = None) -> str:
    if not value.startswith("/"):
        raise ValueError("endpoint must start with '/'")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("endpoint must not contain whitespace or control characters")
    if "?" in value or "#" in value or "\\" in value or ".." in value.split("/"):
        raise ValueError("endpoint must be a plain path (no query, fragment, backslash or ..)")
    if "//" in value:
        raise ValueError("endpoint must not contain empty path segments")
    if placeholder is None:
        if "{" in value or "}" in value:
            raise ValueError("endpoint must not contain placeholders")
    elif value.count(placeholder) != 1:
        raise ValueError(f"endpoint must contain {placeholder} exactly once")
    elif value.replace(placeholder, "").count("{") or value.replace(placeholder, "").count("}"):
        raise ValueError("endpoint contains an unsupported placeholder")
    return value


class BolaUserConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    email_env: str
    password_env: str

    @field_validator("email_env", "password_env")
    @classmethod
    def _env_name(cls, value: str) -> str:
        if not _ENV_NAME_RE.match(value):
            raise ValueError("env var name must be uppercase letters, digits and underscores")
        return value


class BolaUsersConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    owner: BolaUserConfig
    attacker: BolaUserConfig


class BolaCheckConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    name: str = Field(min_length=1, max_length=200)
    login_endpoint: str
    owner_objects_endpoint: str
    object_read_endpoint: str
    object_id_field: str
    response_object_id_field: str
    expected_denied_statuses: list[int] = Field(default_factory=lambda: [401, 403, 404])

    @field_validator("rule_id")
    @classmethod
    def _rule_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError("rule_id must be lowercase letters, digits and hyphens")
        return value

    @field_validator("login_endpoint", "owner_objects_endpoint")
    @classmethod
    def _plain_endpoint(cls, value: str) -> str:
        return _validate_endpoint(value)

    @field_validator("object_read_endpoint")
    @classmethod
    def _read_endpoint(cls, value: str) -> str:
        return _validate_endpoint(value, placeholder=_OBJECT_PLACEHOLDER)

    @field_validator("object_id_field", "response_object_id_field")
    @classmethod
    def _field(cls, value: str) -> str:
        if not _FIELD_RE.match(value):
            raise ValueError("field name must be a simple identifier")
        return value

    @field_validator("expected_denied_statuses")
    @classmethod
    def _statuses(cls, value: list[int]) -> list[int]:
        if not value or any(status < 100 or status > 599 for status in value):
            raise ValueError("expected_denied_statuses must be valid HTTP status codes")
        return sorted(set(value))


class BolaConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    target_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    users: BolaUsersConfig
    check: BolaCheckConfig


def load_bola_config(path: str | Path) -> BolaConfig:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return BolaConfig.model_validate(raw)


def bola_env_names(config: BolaConfig) -> list[str]:
    names = [
        config.users.owner.email_env,
        config.users.owner.password_env,
        config.users.attacker.email_env,
        config.users.attacker.password_env,
    ]
    # Preserve declaration order while removing duplicates.
    return list(dict.fromkeys(names))


# Placeholder used only for the worker-side allowlist preflight; the real id is
# discovered at runtime by the checker.
PREFLIGHT_OBJECT_ID = "00000000-0000-0000-0000-000000000000"


def bola_scope_checks(config: BolaConfig, base_url: str) -> list[tuple[str, str]]:
    """Every request the checker will make, as (method, URL) for ScopeGuard."""
    base = base_url.rstrip("/")
    check = config.check
    return [
        ("POST", base + check.login_endpoint),
        ("GET", base + check.owner_objects_endpoint),
        (
            "GET",
            base + check.object_read_endpoint.replace(_OBJECT_PLACEHOLDER, PREFLIGHT_OBJECT_ID),
        ),
    ]


def effective_bola_config(config: BolaConfig, base_url: str) -> dict[str, object]:
    """Per-run checker config: env-var names and endpoints only, never secrets."""
    return {
        "base_url": base_url.rstrip("/"),
        "users": {
            "owner": {
                "email_env": config.users.owner.email_env,
                "password_env": config.users.owner.password_env,
            },
            "attacker": {
                "email_env": config.users.attacker.email_env,
                "password_env": config.users.attacker.password_env,
            },
        },
        "check": config.check.model_dump(),
    }


__all__ = [
    "BolaCheckConfig",
    "BolaConfig",
    "BolaUserConfig",
    "BolaUsersConfig",
    "bola_env_names",
    "bola_scope_checks",
    "effective_bola_config",
    "load_bola_config",
]
