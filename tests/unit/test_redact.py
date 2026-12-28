"""Redaction rules, evidence capping and identifier masking (canary tokens)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from appsec_platform.findings.redact import (
    EVIDENCE_KEYS,
    RedactionConfig,
    Redactor,
    load_redaction_config,
    load_redactor,
    mask_identifier,
)

ROOT = Path(__file__).resolve().parents[2]
REAL_CONFIG = ROOT / "config/redaction.yaml"

# Synthetic canary values that must never survive redaction.
BEARER_CANARY = "CANARYBEARERTOKEN123456"
BASIC_CANARY = "CANARYBASICBASE64=="
JWT_CANARY = "eyJCANARYHEADER.eyJCANARYPAYLOAD.CANARYSIGNATURE12"
PASSWORD_CANARY = "CanaryPassw0rd!42"
COOKIE_CANARY = "session=canarycookiesession"
EMAIL_CANARY = "canary.person@example.com"
API_KEY_CANARY = "canary-api-key-value-789"


def test_real_config_redacts_seeded_canaries_in_headers_and_bodies() -> None:
    redactor = load_redactor(REAL_CONFIG)
    sample = (
        "GET /api/v2/vehicle/1929186d/location HTTP/1.1\n"
        "Host: crapi-web\n"
        f"Authorization: Bearer {BEARER_CANARY}\n"
        f"Proxy-Authorization: Basic {BASIC_CANARY}\n"
        f"Cookie: {COOKIE_CANARY}\n"
        f"Set-Cookie: {COOKIE_CANARY}; HttpOnly\n"
        f"X-Api-Key: {API_KEY_CANARY}\n"
        f"X-Auth-Token: {API_KEY_CANARY}\n"
        "\n"
        f'{{"email": "{EMAIL_CANARY}", "jwt": "{JWT_CANARY}", '
        f'"password": "{PASSWORD_CANARY}", "api_key": "{API_KEY_CANARY}", '
        f'"refresh_token": "{API_KEY_CANARY}", "note": "user {EMAIL_CANARY} called"}}\n'
        f"proxy: Bearer {BEARER_CANARY}\n"
    )
    redacted = redactor.redact_text(sample)
    for canary in (
        BEARER_CANARY,
        BASIC_CANARY,
        JWT_CANARY,
        PASSWORD_CANARY,
        COOKIE_CANARY,
        EMAIL_CANARY,
        API_KEY_CANARY,
    ):
        assert canary not in redacted
    assert "Authorization: [REDACTED]" in redacted
    assert "Proxy-Authorization: [REDACTED]" in redacted
    assert "Cookie: [REDACTED]" in redacted
    assert "Set-Cookie: [REDACTED]" in redacted
    assert "X-Api-Key: [REDACTED]" in redacted
    assert "X-Auth-Token: [REDACTED]" in redacted
    assert '{"email": "[REDACTED_EMAIL]"' in redacted
    assert '"password": "[REDACTED]"' in redacted
    assert '"api_key": "[REDACTED]"' in redacted
    assert '"refresh_token": "[REDACTED]"' in redacted
    assert "[REDACTED]" in redacted
    assert "user [REDACTED_EMAIL] called" in redacted
    # Applying the rules again is a no-op.
    assert redactor.redact_text(redacted) == redacted


def test_evidence_only_accepts_known_keys_and_strings() -> None:
    redactor = load_redactor(REAL_CONFIG)
    cleaned = redactor.redact_evidence(
        {
            "request_redacted": f"Authorization: Bearer {BEARER_CANARY}",
            "response_redacted": f"contact {EMAIL_CANARY}",
            "notes": "safe note",
        }
    )
    assert set(cleaned) == {"request_redacted", "response_redacted", "notes"}
    assert BEARER_CANARY not in cleaned["request_redacted"]
    assert EMAIL_CANARY not in cleaned["response_redacted"]
    assert cleaned["notes"] == "safe note"
    assert set(cleaned) <= EVIDENCE_KEYS
    assert redactor.redact_evidence({"notes": None}) == {}  # type: ignore[dict-item]

    with pytest.raises(ValueError):
        redactor.redact_evidence({"raw_body": "x"})
    with pytest.raises(ValueError):
        redactor.redact_evidence({"notes": 123})  # type: ignore[dict-item]


def test_cap_text_limits_utf8_bytes_and_appends_marker() -> None:
    base = load_redaction_config(REAL_CONFIG)
    config = base.model_copy(update={"max_evidence_bytes": 64})
    redactor = Redactor(config)
    long_ascii = "a" * 500
    capped = redactor.cap_text(long_ascii)
    assert len(capped.encode("utf-8")) <= 64
    assert capped.endswith(config.truncation_marker)
    assert capped.startswith("a")

    # Multi-byte characters are cut on a valid UTF-8 boundary, never mid-character.
    multibyte = "é" * 200
    capped_multibyte = redactor.cap_text(multibyte)
    capped_multibyte.encode("utf-8")
    assert len(capped_multibyte.encode("utf-8")) <= 64
    assert capped_multibyte.endswith(config.truncation_marker)

    # Text exactly at the limit is kept untouched.
    exact = "b" * 64
    assert redactor.cap_text(exact) == exact


def test_evidence_fields_are_capped() -> None:
    base = load_redaction_config(REAL_CONFIG)
    config = base.model_copy(update={"max_evidence_bytes": 96})
    redactor = Redactor(config)
    cleaned = redactor.redact_evidence({"response_redacted": "x" * 1000})
    value = cleaned["response_redacted"]
    assert len(value.encode("utf-8")) <= 96
    assert value.endswith(config.truncation_marker)


def test_invalid_redaction_configs_are_rejected(tmp_path: Path) -> None:
    invalid_regex = tmp_path / "bad_regex.yaml"
    invalid_regex.write_text(
        "version: 1\nreplacement: '[REDACTED]'\nmax_evidence_bytes: 100\n"
        "truncation_marker: '...'\nrules:\n  - name: broken\n    pattern: '('\n"
        "    replacement: x\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_redaction_config(invalid_regex)

    with pytest.raises(ValidationError):
        RedactionConfig.model_validate(
            {
                "version": 1,
                "replacement": "[REDACTED]",
                "max_evidence_bytes": 0,
                "truncation_marker": "...",
                "rules": [{"name": "email", "pattern": "@", "replacement": "x"}],
            }
        )
    with pytest.raises(ValidationError):
        RedactionConfig.model_validate(
            {
                "version": 1,
                "replacement": "[REDACTED]",
                "max_evidence_bytes": 100,
                "truncation_marker": "...",
                "rules": [],
            }
        )
    with pytest.raises(ValidationError):
        RedactionConfig.model_validate(
            {
                "version": 1,
                "replacement": "[REDACTED]",
                "max_evidence_bytes": 100,
                "truncation_marker": "...",
                "rules": [
                    {"name": "dup", "pattern": "a", "replacement": "x"},
                    {"name": "dup", "pattern": "b", "replacement": "y"},
                ],
            }
        )
    with pytest.raises(ValidationError):
        RedactionConfig.model_validate(
            {
                "version": 1,
                "replacement": "[REDACTED]",
                "max_evidence_bytes": 100,
                "truncation_marker": "...",
                "rules": [{"name": "bad name", "pattern": "a", "replacement": "x"}],
                "extra": True,
            }
        )


def test_mask_identifier_shows_only_first_eight_characters() -> None:
    assert mask_identifier("1929186d-8b67-4163-a208-de52a41f7301") == "1929186d…"
    assert mask_identifier("12345678") == "…"
    assert mask_identifier("short") == "…"
    assert mask_identifier("") == ""
