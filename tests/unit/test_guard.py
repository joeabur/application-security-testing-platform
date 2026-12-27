from __future__ import annotations

import pytest

from appsec_platform.scope.errors import ScopeViolation
from appsec_platform.scope.guard import ScopeGuard
from appsec_platform.scope.models import Allowlist, AllowlistEntry


class FakeResolver:
    def __init__(self, answers: dict[str, list[str]]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def resolve(self, host: str) -> list[str]:
        self.calls.append(host)
        if host not in self.answers:
            raise OSError("no such host")
        return self.answers[host]


def make_allowlist() -> Allowlist:
    return Allowlist(
        targets=[
            AllowlistEntry.model_validate(
                {
                    "id": "lab-juice-shop",
                    "scheme": "http",
                    "host": "juice-shop",
                    "port": 3000,
                    "allowed_path_prefixes": ["/rest", "/api"],
                    "allowed_methods": ["GET", "HEAD"],
                    "rate_limit": {"requests_per_second": 5, "burst": 10},
                    "lab_cidrs": ["172.30.0.0/24"],
                }
            ),
            AllowlistEntry.model_validate(
                {
                    "id": "secure",
                    "scheme": "https",
                    "host": "secure.test",
                    "port": 443,
                    "host_level_only": True,
                    "rate_limit": {"requests_per_second": 5, "burst": 10},
                    "lab_cidrs": ["172.30.0.0/24"],
                }
            ),
        ]
    )


def test_allowed_request_and_pinned_ip() -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({"juice-shop": ["172.30.0.5"]}))
    authorized = guard.authorize("http://juice-shop:3000/rest/products", "GET")
    assert authorized.entry.id == "lab-juice-shop"
    assert authorized.resolved_ips == ("172.30.0.5",)
    assert authorized.pinned_ip == "172.30.0.5"
    assert guard.match("http://juice-shop:3000/rest", "GET")[1].path == "/rest"


@pytest.mark.parametrize(
    ("url", "method", "reason"),
    [
        ("http://other.test:3000/rest", "GET", "target_not_allowed"),
        ("http://juice-shop:3001/rest", "GET", "target_not_allowed"),
        ("https://juice-shop:3000/rest", "GET", "target_not_allowed"),
        ("http://juice-shop:3000/admin", "GET", "path_not_allowed"),
        ("http://juice-shop:3000/rest", "DELETE", "method_not_allowed"),
        ("http://juice-shop:3000/rest", "GET;rm", "method_not_allowed"),
    ],
)
def test_scope_failures(url: str, method: str, reason: str) -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({"juice-shop": ["172.30.0.5"]}))
    with pytest.raises(ScopeViolation) as excinfo:
        guard.authorize(url, method)
    assert excinfo.value.reason == reason


def test_resolves_to_address_outside_lab_cidr() -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({"juice-shop": ["8.8.8.8"]}))
    with pytest.raises(ScopeViolation) as excinfo:
        guard.authorize("http://juice-shop:3000/rest", "GET")
    assert excinfo.value.reason == "resolved_ip_not_allowed"


def test_mixed_answers_are_rejected() -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({"juice-shop": ["172.30.0.5", "10.0.0.5"]}))
    with pytest.raises(ScopeViolation) as excinfo:
        guard.authorize("http://juice-shop:3000/rest", "GET")
    assert excinfo.value.reason == "resolved_ip_not_allowed"


def test_dns_change_after_first_answer_is_rejected() -> None:
    resolver = FakeResolver({"juice-shop": ["172.30.0.5"]})
    guard = ScopeGuard(make_allowlist(), resolver)
    assert guard.authorize("http://juice-shop:3000/rest", "GET").pinned_ip == "172.30.0.5"
    resolver.answers["juice-shop"] = ["8.8.8.8"]
    with pytest.raises(ScopeViolation) as excinfo:
        guard.authorize("http://juice-shop:3000/rest", "GET")
    assert excinfo.value.reason == "resolved_ip_not_allowed"


def test_dns_failures_are_errors_not_passes() -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({}))
    with pytest.raises(ScopeViolation) as excinfo:
        guard.authorize("http://juice-shop:3000/rest", "GET")
    assert excinfo.value.reason == "dns_failed"

    empty = ScopeGuard(make_allowlist(), FakeResolver({"juice-shop": []}))
    with pytest.raises(ScopeViolation) as excinfo2:
        empty.authorize("http://juice-shop:3000/rest", "GET")
    assert excinfo2.value.reason == "dns_failed"


def test_https_host_level_skips_path_and_method_checks() -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({"secure.test": ["172.30.0.9"]}))
    entry, target = guard.match("https://secure.test/anything", "GET")
    assert entry.id == "secure"
    assert target.path == "/anything"


def test_ip_encoding_never_matches_even_with_allowlisted_cidr() -> None:
    guard = ScopeGuard(make_allowlist(), FakeResolver({"juice-shop": ["172.30.0.5"]}))
    for url in (
        "http://2130706433:3000/rest",
        "http://0x7f000001:3000/rest",
        "http://127.1:3000/rest",
        "http://[::ffff:172.30.0.5]:3000/rest",
    ):
        with pytest.raises(ScopeViolation):
            guard.authorize(url, "GET")
