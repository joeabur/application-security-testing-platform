"""Core helpers: token format/hashing, UUIDv7, rate limiter, scan outcome invariants."""

from __future__ import annotations

import uuid

import pytest

from appsec_platform.api.ratelimit import ApiRateLimiter
from appsec_platform.core.ids import uuid7_str
from appsec_platform.core.security import (
    VALID_SCOPES,
    hash_token,
    issue_token,
    parse_token_id,
    validate_scopes,
    verify_token,
)
from appsec_platform.scanners.base import ScanOutcome


def test_issued_token_format_and_verification() -> None:
    issued = issue_token()
    assert issued.token.startswith(f"ast_{issued.token_id}_")
    assert len(issued.token_id) == 16
    assert len(issued.token.split("_", 2)[2]) >= 32
    assert parse_token_id(issued.token) == issued.token_id
    assert issued.token_hash.startswith("$argon2id$")
    assert issued.token not in issued.token_hash
    assert verify_token(issued.token_hash, issued.token) is True
    assert verify_token(issued.token_hash, issued.token + "x") is False
    assert verify_token("not-a-hash", issued.token) is False


def test_tokens_are_unique() -> None:
    tokens = {issue_token().token for _ in range(20)}
    assert len(tokens) == 20


def test_hash_is_salted() -> None:
    assert hash_token("ast_x") != hash_token("ast_x")


@pytest.mark.parametrize(
    "token",
    [
        "",
        "ast_",
        "secret",
        "ast_0123456789abcdef",
        "ast_0123456789abcdef_short",
        "ast_ZZZZZZZZZZZZZZZZ_" + "a" * 40,
        "AST_0123456789abcdef_" + "a" * 40,
        "ast_0123456789abcdef_" + "a" * 40 + " trailing",
    ],
)
def test_malformed_tokens_have_no_id(token: str) -> None:
    assert parse_token_id(token) is None


def test_scope_validation() -> None:
    assert validate_scopes(["jobs:write", "jobs:read", "jobs:write"]) == ["jobs:write", "jobs:read"]
    assert set(VALID_SCOPES) == {"jobs:read", "jobs:write", "reports:read"}
    with pytest.raises(ValueError):
        validate_scopes([])
    with pytest.raises(ValueError):
        validate_scopes(["admin"])


def test_uuid7_version_and_variant() -> None:
    value = uuid.UUID(uuid7_str())
    assert value.version == 7
    assert value.variant == uuid.RFC_4122
    assert len(uuid7_str()) == 36


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_api_rate_limiter_token_bucket_and_retry_after() -> None:
    clock = FakeClock()
    limiter = ApiRateLimiter(
        token_rate=1.0,
        token_burst=2,
        target_rate=0.5,
        target_burst=1,
        clock=clock,
    )
    assert limiter.check_token("t1") is None
    assert limiter.check_token("t1") is None
    retry = limiter.check_token("t1")
    assert retry == 1.0
    # Another token is independent.
    assert limiter.check_token("t2") is None
    clock.now += 1.0
    assert limiter.check_token("t1") is None
    assert limiter.check_token("t1") == 1.0

    assert limiter.check_target("lab-juice-shop") is None
    assert limiter.check_target("lab-juice-shop") == 2.0
    clock.now += 2.0
    assert limiter.check_target("lab-juice-shop") is None

    # Invalid-auth buckets are separate from valid token buckets (burst 2 here).
    assert limiter.check_invalid("client") is None
    assert limiter.check_invalid("client") is None
    assert limiter.check_invalid("client") == 1.0
    assert limiter.check_token("fresh") is None


def test_api_rate_limiter_buckets_are_bounded_lru() -> None:
    clock = FakeClock()
    limiter = ApiRateLimiter(
        token_rate=1.0,
        token_burst=1,
        target_rate=1.0,
        target_burst=1,
        clock=clock,
        max_buckets=2,
    )
    for key in ("a", "b", "c", "d", "e"):
        assert limiter.check_token(key) is None
    assert list(limiter._token_buckets) == ["d", "e"]
    # Accessing a key marks it most-recently used, so the oldest is evicted.
    assert limiter.check_token("d") == 1.0
    assert limiter.check_token("f") is None
    assert list(limiter._token_buckets) == ["d", "f"]
    assert len(limiter._token_buckets) == 2
    for index in range(10):
        limiter.check_invalid(f"client-{index}")
    assert len(limiter._invalid_buckets) == 2
    assert len(limiter._target_buckets) == 0


def test_scan_outcome_invariants() -> None:
    finding = {"id": "x"}
    assert ScanOutcome("completed", "PASS", "clean", 0).check_status == "PASS"
    assert ScanOutcome("completed", "FAIL", "found", 1, [finding]).check_status == "FAIL"
    assert ScanOutcome.error("boom").check_status == "ERROR"
    assert ScanOutcome.not_assessed("missing").check_status == "NOT_ASSESSED"

    with pytest.raises(ValueError):
        ScanOutcome("completed", "PASS", "clean", 0, [finding])
    with pytest.raises(ValueError):
        ScanOutcome("completed", "FAIL", "found", 1, [])
    with pytest.raises(ValueError):
        ScanOutcome("error", "ERROR", "boom", 2, [finding])
    with pytest.raises(ValueError):
        ScanOutcome("error", "PASS", "bad", 2)
    with pytest.raises(ValueError):
        ScanOutcome("not_assessed", "PASS", "bad", None)
    with pytest.raises(ValueError):
        ScanOutcome("completed", "ERROR", "bad", 0)
