"""Strict URL canonicalisation for scope checks.

The goal is to reject ambiguous or non-canonical target URLs rather than
"cleaning them up": ambiguous host encodings, userinfo, backslashes and
percent-encoded separators are exactly the inputs used to bypass naive
allowlists.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from appsec_platform.scope.errors import ScopeViolation

MAX_URL_LEN = 4096
_ALLOWED_SCHEMES = ("http", "https")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$")
_ENCODED_SEPARATOR_RE = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
_ASCII_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_CONNECT_AUTHORITY_FORBIDDEN = frozenset("#?/@\\")


@dataclass(frozen=True)
class CanonicalTarget:
    scheme: str
    host: str
    port: int
    path: str
    query: str
    raw: str

    @property
    def origin_form(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")

    @property
    def host_header(self) -> str:
        default = 80 if self.scheme == "http" else 443
        return self.host if self.port == default else f"{self.host}:{self.port}"

    @property
    def redacted_url(self) -> str:
        """Scheme/host/port/path without query (query may carry tokens)."""
        default = 80 if self.scheme == "http" else 443
        authority = self.host_header if self.port != default else self.host
        return f"{self.scheme}://{authority}{self.path}"


def validate_hostname(value: str) -> str:
    """Validate a DNS hostname. Raises ValueError. Used for URLs and allowlists."""
    if not value:
        raise ValueError("invalid_host: empty host")
    if len(value) > 253:
        raise ValueError("invalid_host: host too long")
    if not value.isascii():
        raise ValueError("invalid_host: non-ASCII host")
    if value.endswith(".") or ".." in value:
        raise ValueError("invalid_host: trailing or empty label")
    if ":" in value or "/" in value:
        raise ValueError("invalid_host: unexpected character")
    host = value.lower()
    labels = host.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValueError("invalid_host: bad label")
    # IP literal or IP encoding (decimal, hex, octal, shorthand).
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("ip_literal_not_allowed: IP literals are not allowed as targets")
    if _NUMERIC_LABEL_RE.match(labels[-1]) or any(
        label.startswith("0x") and len(label) > 2 for label in labels
    ):
        raise ValueError("ip_literal_not_allowed: ambiguous numeric host")
    return host


def normalize_prefix(prefix: str) -> str:
    """Normalise an allowlist path prefix. Raises ValueError."""
    if not isinstance(prefix, str) or not prefix.startswith("/"):
        raise ValueError(f"invalid path prefix: {prefix!r}")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in prefix):
        raise ValueError(f"invalid path prefix: {prefix!r}")
    decoded = _decode_for_traversal_check(prefix)
    if "\\" in decoded or ".." in decoded.split("/"):
        raise ValueError(f"invalid path prefix: {prefix!r}")
    return _norm_path(prefix)


def _decode_for_traversal_check(path: str) -> str:
    if _ENCODED_SEPARATOR_RE.search(path):
        raise ValueError("encoded_separator_not_allowed")
    once = unquote(path)
    if _ENCODED_SEPARATOR_RE.search(once):
        raise ValueError("encoded_separator_not_allowed")
    twice = unquote(once)
    if "\\" in once or "\\" in twice:
        raise ValueError("backslash_not_allowed")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in twice):
        raise ValueError("control_character_not_allowed")
    if ".." in once.split("/") or ".." in twice.split("/"):
        raise ValueError("path_traversal")
    return twice


def _norm_path(path: str) -> str:
    normalized = posixpath.normpath(path)
    normalized = "/" + normalized.lstrip("/")
    if path.endswith("/") and normalized != "/":
        normalized += "/"
    return normalized


def canonicalize_url(raw: str) -> CanonicalTarget:
    """Parse and strictly canonicalise an absolute http(s) URL.

    Raises ScopeViolation with a stable reason code for anything ambiguous.
    """
    if not isinstance(raw, str) or not raw:
        raise ScopeViolation("invalid_url", "empty URL")
    if len(raw) > MAX_URL_LEN:
        raise ScopeViolation("invalid_url", "URL too long")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw):
        raise ScopeViolation("invalid_url", "non-ASCII, whitespace or control character in URL")
    if "\\" in raw:
        raise ScopeViolation("backslash_not_allowed", "backslash in URL")

    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ScopeViolation("invalid_url", "unparseable URL") from exc

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ScopeViolation("scheme_not_allowed", f"scheme {scheme!r} is not allowed")
    if not raw.lower().startswith(scheme + "://"):
        raise ScopeViolation("invalid_url", "URL must be absolute")

    netloc = parts.netloc
    if not netloc:
        raise ScopeViolation("invalid_url", "missing authority")
    if "@" in netloc:
        raise ScopeViolation("userinfo_not_allowed", "userinfo in authority")
    if "%" in netloc:
        raise ScopeViolation("encoded_authority_not_allowed", "percent-encoding in authority")
    if "[" in netloc or "]" in netloc:
        raise ScopeViolation("ip_literal_not_allowed", "IPv6 literal in authority")
    if netloc.count(":") > 1:
        raise ScopeViolation("invalid_url", "ambiguous authority")

    host_raw, sep, port_raw = netloc.partition(":")
    if not host_raw:
        raise ScopeViolation("invalid_url", "missing host")
    if host_raw.endswith("."):
        host_raw = host_raw[:-1]
    try:
        host = validate_hostname(host_raw)
    except ValueError as exc:
        message = str(exc)
        if message.startswith("ip_literal_not_allowed"):
            raise ScopeViolation("ip_literal_not_allowed", "IP literal or IP encoding") from exc
        raise ScopeViolation("host_not_allowed", "invalid hostname") from exc

    if sep:
        if not _ASCII_PORT_RE.fullmatch(port_raw):
            raise ScopeViolation("port_not_allowed", "invalid port")
        if port_raw != str(int(port_raw)):
            raise ScopeViolation("port_not_allowed", "non-canonical port")
        port = int(port_raw)
        if not 1 <= port <= 65535:
            raise ScopeViolation("port_not_allowed", "port out of range")
    else:
        port = 80 if scheme == "http" else 443

    path = parts.path or "/"
    if not path.startswith("/"):
        raise ScopeViolation("invalid_url", "path must start with /")
    try:
        _decode_for_traversal_check(path)
    except ValueError as exc:
        raise ScopeViolation(str(exc), "unsafe path") from exc
    if any(segment == ".." for segment in path.split("/")):
        raise ScopeViolation("path_traversal", "dot-dot segment in path")

    normalized_path = _norm_path(path)
    return CanonicalTarget(
        scheme=scheme,
        host=host,
        port=port,
        path=normalized_path,
        query=parts.query,
        raw=raw,
    )


def canonicalize_connect_authority(authority: str) -> CanonicalTarget:
    """Validate the ``host:port`` authority of an HTTP CONNECT request."""
    if (
        authority.count(":") != 1
        or any(ch in _CONNECT_AUTHORITY_FORBIDDEN for ch in authority)
        or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in authority)
    ):
        raise ScopeViolation("invalid_url", "CONNECT requires host:port")
    host, port_raw = authority.split(":", 1)
    if not host or not _ASCII_PORT_RE.fullmatch(port_raw):
        raise ScopeViolation("port_not_allowed", "invalid port")
    return canonicalize_url(f"https://{host}:{port_raw}/")
