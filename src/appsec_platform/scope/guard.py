"""ScopeGuard: allowlist matching, DNS resolution and pinned-IP validation."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from appsec_platform.scope.canonical import CanonicalTarget, canonicalize_url
from appsec_platform.scope.errors import ScopeViolation
from appsec_platform.scope.models import Allowlist, AllowlistEntry
from appsec_platform.scope.resolver import Resolver, SystemResolver

_METHOD_ALLOWED_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")


@dataclass(frozen=True)
class AuthorizedTarget:
    entry: AllowlistEntry
    target: CanonicalTarget
    resolved_ips: tuple[str, ...]
    pinned_ip: str


class ScopeGuard:
    def __init__(self, allowlist: Allowlist, resolver: Resolver | None = None) -> None:
        self.allowlist = allowlist
        self.resolver: Resolver = resolver or SystemResolver()

    def match(self, raw_url: str, method: str) -> tuple[AllowlistEntry, CanonicalTarget]:
        """Canonicalise and match a request against the allowlist (no DNS)."""
        if not method or any(ch not in _METHOD_ALLOWED_CHARS for ch in method):
            raise ScopeViolation("method_not_allowed", "invalid method token")
        target = canonicalize_url(raw_url)
        entry = self.allowlist.find(target.scheme, target.host, target.port)
        if entry is None:
            raise ScopeViolation(
                "target_not_allowed",
                f"{target.scheme}://{target.host}:{target.port} is not allowlisted",
            )
        if entry.host_level_only:
            return entry, target
        if method not in entry.allowed_methods:
            raise ScopeViolation("method_not_allowed", f"{method} not allowed for {entry.id}")
        if not _path_allowed(target.path, entry.allowed_path_prefixes):
            raise ScopeViolation("path_not_allowed", f"{target.path} not allowed for {entry.id}")
        return entry, target

    def resolve(self, entry: AllowlistEntry, target: CanonicalTarget) -> tuple[str, ...]:
        """Resolve the target host and require every address to be in the lab CIDRs."""
        try:
            addresses = self.resolver.resolve(target.host)
        except OSError as exc:
            raise ScopeViolation("dns_failed", "DNS resolution failed") from exc
        if not addresses:
            raise ScopeViolation("dns_failed", "no addresses returned")

        networks = [ipaddress.ip_network(cidr, strict=True) for cidr in entry.lab_cidrs]
        parsed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for raw in addresses:
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise ScopeViolation("dns_failed", "resolver returned an invalid address") from exc
            if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                raise ScopeViolation("resolved_ip_not_allowed", f"{ip} is a forbidden address")
            if not any(ip in network for network in networks if network.version == ip.version):
                raise ScopeViolation(
                    "resolved_ip_not_allowed", f"{ip} is outside the lab CIDRs for {entry.id}"
                )
            parsed.append(ip)
        return tuple(str(ip) for ip in parsed)

    def authorize(self, raw_url: str, method: str, *, resolve: bool = True) -> AuthorizedTarget:
        """Full check: allowlist match + DNS resolution + pinned IP validation."""
        entry, target = self.match(raw_url, method)
        if not resolve:
            return AuthorizedTarget(entry=entry, target=target, resolved_ips=(), pinned_ip="")
        resolved = self.resolve(entry, target)
        return AuthorizedTarget(
            entry=entry, target=target, resolved_ips=resolved, pinned_ip=resolved[0]
        )


def _path_allowed(path: str, prefixes: list[str]) -> bool:
    for prefix in prefixes:
        if prefix == "/":
            return True
        if path == prefix or path.startswith(prefix.rstrip("/") + "/"):
            return True
    return False
