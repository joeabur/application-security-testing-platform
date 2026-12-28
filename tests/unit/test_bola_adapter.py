"""BOLA host-side adapter and config tests (fixtures for PASS/FAIL/ERROR/NOT_ASSESSED)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from appsec_platform.findings.redact import EVIDENCE_KEYS, load_redactor
from appsec_platform.findings.schema import TargetRef
from appsec_platform.scanners.bola import parse_bola_output
from appsec_platform.scanners.bola_config import (
    PREFLIGHT_OBJECT_ID,
    bola_env_names,
    bola_scope_checks,
    effective_bola_config,
    load_bola_config,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/scanners/bola"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
REDACTOR = load_redactor(ROOT / "config/redaction.yaml")
CONFIG = load_bola_config(ROOT / "config/bola_crapi.yaml")
TARGET = TargetRef(target_id="lab-crapi", scheme="http", host="crapi-web", port=80)
BASE_URL = "http://crapi-web:80"


def _parse(
    output: bytes | str | None,
    exit_code: int | None = 0,
    *,
    timed_out: bool = False,
    target: TargetRef = TARGET,
):
    return parse_bola_output(
        output,
        exit_code=exit_code,
        timed_out=timed_out,
        target=target,
        scan_run_id="01900000-0000-7000-8000-0000000000ad",
        tool_version="3.12.16",
        redactor=REDACTOR,
        check=CONFIG.check,
        target_base_url=BASE_URL,
    )


def test_fail_fixture_becomes_redacted_finding() -> None:
    raw = (FIXTURES / "fail.json").read_bytes()
    outcome = _parse(raw, 0)
    assert (outcome.run_status, outcome.check_status, outcome.exit_code) == (
        "completed",
        "FAIL",
        0,
    )
    assert outcome.reason == "1 finding(s)"
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert list(VALIDATOR.iter_errors(finding)) == []
    assert finding["title"] == "Another user's vehicle location is readable (BOLA)"
    assert finding["severity"] == "high"
    assert finding["confidence"] == "high"
    assert finding["cwe"] == [639]
    assert finding["location"] == {
        "kind": "endpoint",
        "url": "http://crapi-web:80/identity/api/v2/vehicle/1929186d…/location",
        "method": "GET",
    }
    assert finding["sources"] == [
        {
            "tool": "bola",
            "tool_version": "3.12.16",
            "rule_id": "crapi-object-read",
            "scan_run_id": "01900000-0000-7000-8000-0000000000ad",
            "finding_id": finding["id"],
        }
    ]
    assert set(finding["evidence"]) <= EVIDENCE_KEYS
    evidence = finding["evidence"]
    assert "1929186d-8b67-4163-a208-de52a41f7301" not in json.dumps(finding)
    assert evidence["request_redacted"].startswith(
        "GET /identity/api/v2/vehicle/1929186d…/location HTTP/1.1\n"
    )
    assert "Authorization: [REDACTED]" in evidence["request_redacted"]
    body = json.loads(evidence["response_redacted"].split("\n\n", 1)[1])
    assert body == {
        "carId": "1929186d…",
        "email": "[REDACTED_EMAIL]",
        "fullName": "[REDACTED]",
        "vehicleLocation": {"latitude": "[REDACTED]", "longitude": "[REDACTED]"},
    }
    assert "rule: bola:crapi-object-read" in evidence["notes"]
    assert "1929186d…" in evidence["notes"]
    assert finding["remediation"] is not None
    assert finding["references"]


def test_pass_fixture_is_pass() -> None:
    outcome = _parse((FIXTURES / "pass.json").read_bytes(), 0)
    assert (outcome.run_status, outcome.check_status) == ("completed", "PASS")
    assert outcome.reason == "bola_object_access_denied (status 403)"
    assert outcome.findings == []


def test_not_assessed_fixture_is_not_assessed() -> None:
    outcome = _parse((FIXTURES / "not_assessed.json").read_bytes(), 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "bola_user_config_missing: missing credentials for attacker",
    )
    assert outcome.exit_code is None
    assert outcome.findings == []


def test_error_fixture_is_error() -> None:
    outcome = _parse((FIXTURES / "error.json").read_bytes(), 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "bola_unexpected_status: status 500",
    )


def test_mismatched_object_ids_never_become_finding() -> None:
    outcome = _parse((FIXTURES / "mismatch.json").read_bytes(), 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "invalid_output",
    )


def test_timeout_and_nonzero_exit_are_errors() -> None:
    raw = (FIXTURES / "fail.json").read_bytes()
    timed_out = _parse(raw, None, timed_out=True)
    assert (timed_out.run_status, timed_out.check_status, timed_out.reason) == (
        "error",
        "ERROR",
        "timeout",
    )
    nonzero = _parse(raw, 137)
    assert (nonzero.run_status, nonzero.check_status, nonzero.reason) == (
        "error",
        "ERROR",
        "bola_exit_code_137",
    )
    missing = _parse(None, 0)
    assert (missing.run_status, missing.check_status, missing.reason) == (
        "error",
        "ERROR",
        "missing_output",
    )


@pytest.mark.parametrize(
    "raw",
    [
        b"{not json",
        b"[]",
        b"{}",
        json.dumps({"outcome": "unknown", "reason": "x"}).encode(),
        json.dumps({"outcome": "pass"}).encode(),
        json.dumps({"outcome": "fail", "reason": "bola_object_disclosed"}).encode(),
        json.dumps(
            {
                "outcome": "fail",
                "reason": "bola_object_disclosed",
                "status_code": 200,
                "object_id_masked": "1929186d…",
                "response_object_id_masked": "1929186d…",
                "response_fields": ["fullName"],
            }
        ).encode(),
        json.dumps(
            {
                "outcome": "fail",
                "reason": "bola_object_disclosed",
                "status_code": 200,
                "object_id_masked": "Bearer CANARYTOKEN123",
                "response_object_id_masked": "Bearer CANARYTOKEN123",
                "response_fields": ["carId"],
            }
        ).encode(),
        json.dumps(
            {
                "outcome": "fail",
                "reason": "bola_object_disclosed",
                "status_code": 403,
                "object_id_masked": "1929186d…",
                "response_object_id_masked": "1929186d…",
                "response_fields": ["carId"],
            }
        ).encode(),
    ],
)
def test_malformed_or_unproven_results_are_errors(raw: bytes) -> None:
    outcome = _parse(raw, 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "invalid_output",
    ), raw


def test_untrusted_extra_fields_are_ignored_and_never_stored() -> None:
    payload = json.loads((FIXTURES / "fail.json").read_text(encoding="utf-8"))
    payload["raw_response"] = "CANARYRAWRESPONSE"
    payload["password"] = "CANARYPASSWORD"
    payload["response_fields"] = [
        "carId",
        "password",
        "../not a field",
        *[f"field_{index}" for index in range(80)],
    ]
    outcome = _parse(json.dumps(payload), 0)
    assert outcome.check_status == "FAIL"
    finding = outcome.findings[0]
    serialized = json.dumps(finding)
    assert "CANARYRAWRESPONSE" not in serialized
    assert "CANARYPASSWORD" not in serialized
    assert "../not a field" not in serialized
    assert list(VALIDATOR.iter_errors(finding)) == []


# ---------------------------------------------------------------------- config


def test_real_bola_config_is_valid_and_secret_free() -> None:
    assert CONFIG.target_id == "lab-crapi"
    assert CONFIG.users.owner.email_env == "CRAPI_BOLA_OWNER_EMAIL"
    assert CONFIG.users.owner.password_env == "CRAPI_BOLA_OWNER_PASSWORD"
    assert CONFIG.users.attacker.email_env == "CRAPI_BOLA_ATTACKER_EMAIL"
    assert CONFIG.users.attacker.password_env == "CRAPI_BOLA_ATTACKER_PASSWORD"
    assert CONFIG.check.rule_id == "crapi-object-read"
    assert CONFIG.check.login_endpoint == "/identity/api/auth/login"
    assert CONFIG.check.owner_objects_endpoint == "/identity/api/v2/vehicle/vehicles"
    assert CONFIG.check.object_read_endpoint == "/identity/api/v2/vehicle/{object_id}/location"
    assert CONFIG.check.object_id_field == "uuid"
    assert CONFIG.check.response_object_id_field == "carId"
    assert CONFIG.check.expected_denied_statuses == [401, 403, 404]
    raw_text = (ROOT / "config/bola_crapi.yaml").read_text(encoding="utf-8")
    for needle in ("@example.com", "password:", "token:"):
        assert needle not in raw_text


def test_bola_config_helpers() -> None:
    names = bola_env_names(CONFIG)
    assert names == [
        "CRAPI_BOLA_OWNER_EMAIL",
        "CRAPI_BOLA_OWNER_PASSWORD",
        "CRAPI_BOLA_ATTACKER_EMAIL",
        "CRAPI_BOLA_ATTACKER_PASSWORD",
    ]
    checks = bola_scope_checks(CONFIG, BASE_URL + "/")
    assert checks == [
        ("POST", "http://crapi-web:80/identity/api/auth/login"),
        ("GET", "http://crapi-web:80/identity/api/v2/vehicle/vehicles"),
        (
            "GET",
            f"http://crapi-web:80/identity/api/v2/vehicle/{PREFLIGHT_OBJECT_ID}/location",
        ),
    ]
    effective = effective_bola_config(CONFIG, BASE_URL + "/")
    assert effective["base_url"] == BASE_URL
    assert set(effective) == {"base_url", "users", "check"}
    assert effective["users"] == {
        "owner": {
            "email_env": "CRAPI_BOLA_OWNER_EMAIL",
            "password_env": "CRAPI_BOLA_OWNER_PASSWORD",
        },
        "attacker": {
            "email_env": "CRAPI_BOLA_ATTACKER_EMAIL",
            "password_env": "CRAPI_BOLA_ATTACKER_PASSWORD",
        },
    }
    assert set(effective["users"]["owner"]) == {"email_env", "password_env"}
    assert "password" not in effective["users"]["owner"]


def _valid_raw() -> dict[str, Any]:
    return {
        "version": 1,
        "target_id": "lab-crapi",
        "users": {
            "owner": {"email_env": "OWNER_EMAIL", "password_env": "OWNER_PASSWORD"},
            "attacker": {"email_env": "ATTACKER_EMAIL", "password_env": "ATTACKER_PASSWORD"},
        },
        "check": {
            "rule_id": "crapi-object-read",
            "name": "BOLA",
            "login_endpoint": "/login",
            "owner_objects_endpoint": "/objects",
            "object_read_endpoint": "/objects/{object_id}",
            "object_id_field": "uuid",
            "response_object_id_field": "id",
        },
    }


def _check(raw: dict[str, Any]) -> dict[str, Any]:
    from appsec_platform.scanners.bola_config import BolaConfig

    return BolaConfig.model_validate(raw).model_dump()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda raw: raw.update({"extra": True}),
        lambda raw: raw["users"]["owner"].update({"password_env": "lowercase"}),
        lambda raw: raw["users"]["owner"].update({"password": "plaintext-secret"}),
        lambda raw: raw["check"].update({"login_endpoint": "login"}),
        lambda raw: raw["check"].update({"login_endpoint": "/login?x=1"}),
        lambda raw: raw["check"].update({"login_endpoint": "/a/../b"}),
        lambda raw: raw["check"].update({"object_read_endpoint": "/objects/static"}),
        lambda raw: raw["check"].update(
            {"object_read_endpoint": "/objects/{object_id}/{object_id}"}
        ),
        lambda raw: raw["check"].update({"object_read_endpoint": "/objects/{id}"}),
        lambda raw: raw["check"].update({"expected_denied_statuses": []}),
        lambda raw: raw["check"].update({"rule_id": "Bad Rule"}),
        lambda raw: raw["check"].update({"object_id_field": "uuid; drop"}),
        lambda raw: raw.update({"target_id": "../x"}),
    ],
)
def test_invalid_bola_configs_are_rejected(mutate: Any) -> None:
    raw = _valid_raw()
    mutate(raw)
    with pytest.raises(ValidationError):
        _check(raw)


def test_defaults_applied_to_minimal_check_config() -> None:
    validated = _check(_valid_raw())
    assert validated["check"]["expected_denied_statuses"] == [401, 403, 404]
