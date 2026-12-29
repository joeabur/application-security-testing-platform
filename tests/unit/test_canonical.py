from __future__ import annotations

import pytest

from appsec_platform.scope.canonical import (
    canonicalize_connect_authority,
    canonicalize_url,
    normalize_prefix,
)
from appsec_platform.scope.errors import ScopeViolation


def test_canonical_url_basic() -> None:
    target = canonicalize_url("http://Juice-Shop:3000/rest/products/search?q=apple")
    assert target.scheme == "http"
    assert target.host == "juice-shop"
    assert target.port == 3000
    assert target.path == "/rest/products/search"
    assert target.query == "q=apple"
    assert target.origin_form == "/rest/products/search?q=apple"
    assert target.host_header == "juice-shop:3000"
    assert target.redacted_url == "http://juice-shop:3000/rest/products/search"


def test_trailing_dot_is_stripped_once() -> None:
    target = canonicalize_url("http://juice-shop.:3000/")
    assert target.host == "juice-shop"


def test_default_port_from_scheme() -> None:
    assert canonicalize_url("http://juice-shop/").port == 80
    assert canonicalize_url("https://juice-shop/").port == 443


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("ftp://juice-shop/", "scheme_not_allowed"),
        ("//juice-shop:3000/", "scheme_not_allowed"),
        ("http://user@juice-shop:3000/", "userinfo_not_allowed"),
        ("http://juice-shop:3000\\@evil/", "backslash_not_allowed"),
        ("http://juice-shop%2eevil:3000/", "encoded_authority_not_allowed"),
        ("http://2130706433:3000/", "ip_literal_not_allowed"),
        ("http://0x7f000001:3000/", "ip_literal_not_allowed"),
        ("http://0177.0.0.1:3000/", "ip_literal_not_allowed"),
        ("http://127.1:3000/", "ip_literal_not_allowed"),
        ("http://127.0.0.1:3000/", "ip_literal_not_allowed"),
        ("http://[::ffff:127.0.0.1]:3000/", "ip_literal_not_allowed"),
        ("http://juice-shop:03000/", "port_not_allowed"),
        ("http://juice-shop:0/", "port_not_allowed"),
        ("http://juice-shop:70000/", "port_not_allowed"),
        ("http://juice-shop:\u00b2/", "invalid_url"),
        ("http://juice-shop:\u00b2\u00b2/", "invalid_url"),
        ("http://juice-shop:8000/\U0001f600", "invalid_url"),
        ("http://juice-shop:3000/a/../admin", "path_traversal"),
        ("http://juice-shop:3000/%2e%2e/admin", "path_traversal"),
        ("http://juice-shop:3000/a%2fb", "encoded_separator_not_allowed"),
        ("http://juice-shop:3000/ok\n", "invalid_url"),
        ("http://juice-shop:3000/ok ", "invalid_url"),
        ("http://juice-shop..:3000/", "host_not_allowed"),
        ("http://:3000/", "invalid_url"),
    ],
)
def test_bad_urls_are_rejected(url: str, reason: str) -> None:
    with pytest.raises(ScopeViolation) as excinfo:
        canonicalize_url(url)
    assert excinfo.value.reason == reason


def test_connect_authority() -> None:
    target = canonicalize_connect_authority("juice-shop:443")
    assert target.scheme == "https"
    assert target.host == "juice-shop"
    assert target.port == 443
    with pytest.raises(ScopeViolation):
        canonicalize_connect_authority("juice-shop")
    with pytest.raises(ScopeViolation):
        canonicalize_connect_authority("127.0.0.1:443")


@pytest.mark.parametrize(
    "authority",
    [
        "juice-shop#evil:8443",
        "juice-shop?x:8443",
        "juice-shop/path:8443",
        "user@juice-shop:8443",
        "juice-shop:\u00b2",
        ":443",
        "",
    ],
)
def test_malformed_connect_authority_is_rejected(authority: str) -> None:
    with pytest.raises(ScopeViolation):
        canonicalize_connect_authority(authority)


def test_normalize_prefix() -> None:
    assert normalize_prefix("/rest/") == "/rest/"
    assert normalize_prefix("/") == "/"
    with pytest.raises(ValueError):
        normalize_prefix("/rest/../admin")
    with pytest.raises(ValueError):
        normalize_prefix("rest")
    with pytest.raises(ValueError):
        normalize_prefix("/%2e%2e/admin")
