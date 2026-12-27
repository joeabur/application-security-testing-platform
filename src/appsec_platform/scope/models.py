"""Allowlist models and loading/validation."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from appsec_platform.scope.canonical import normalize_prefix


class RateLimit(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    requests_per_second: float = Field(gt=0, le=1000)
    burst: int = Field(gt=0, le=10_000)


class AllowlistEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    scheme: str = Field(pattern=r"^(http|https)$")
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    allowed_path_prefixes: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    rate_limit: RateLimit
    lab_cidrs: list[str] = Field(min_length=1)
    host_level_only: bool = False

    @field_validator("host")
    @classmethod
    def _host_is_dns_name(cls, value: str) -> str:
        from appsec_platform.scope.canonical import validate_hostname

        return validate_hostname(value)

    @field_validator("allowed_path_prefixes")
    @classmethod
    def _prefixes(cls, value: list[str]) -> list[str]:
        return [normalize_prefix(prefix) for prefix in value]

    @field_validator("allowed_methods")
    @classmethod
    def _methods(cls, value: list[str]) -> list[str]:
        allowed = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
        methods = [method.upper() for method in value]
        bad = set(methods) - allowed
        if bad:
            raise ValueError(f"unsupported methods: {sorted(bad)}")
        return methods

    @field_validator("lab_cidrs")
    @classmethod
    def _cidrs(cls, value: list[str]) -> list[str]:
        parsed: list[str] = []
        for raw in value:
            try:
                network = ipaddress.ip_network(raw, strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR {raw!r}") from exc
            if (
                not network.is_private
                or network.is_loopback
                or network.is_link_local
                or network.is_multicast
                or network.is_unspecified
                or network.is_reserved
            ):
                raise ValueError(
                    f"lab_cidrs must be private, non-loopback, non-link-local: {raw!r}"
                )
            parsed.append(str(network))
        return parsed

    @model_validator(mode="after")
    def _scheme_rules(self) -> AllowlistEntry:
        if self.scheme == "https" and not self.host_level_only:
            raise ValueError("https entries must be host_level_only (CONNECT cannot see paths)")
        if self.scheme == "http" and self.host_level_only:
            raise ValueError("host_level_only is only valid for https entries")
        if not self.host_level_only:
            if not self.allowed_path_prefixes:
                raise ValueError("http entries need allowed_path_prefixes")
            if not self.allowed_methods:
                raise ValueError("http entries need allowed_methods")
        return self


class Allowlist(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    targets: list[AllowlistEntry]

    @model_validator(mode="after")
    def _unique_ids(self) -> Allowlist:
        ids = [entry.id for entry in self.targets]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate target ids in allowlist")
        return self

    def find(self, scheme: str, host: str, port: int) -> AllowlistEntry | None:
        for entry in self.targets:
            if entry.scheme == scheme and entry.host == host and entry.port == port:
                return entry
        return None


def load_allowlist(path: str | Path) -> Allowlist:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return Allowlist.model_validate(raw)
