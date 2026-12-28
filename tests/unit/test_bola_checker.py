"""crAPI BOLA checker tests: injected transport, outcomes and secret hygiene."""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from appsec_platform.scanners import bola_crapi
from appsec_platform.scanners.bola_config import effective_bola_config, load_bola_config
from appsec_platform.scanners.bola_crapi import (
    HttpResponse,
    evaluate_bola,
    main,
    mask_identifier,
)

ROOT = Path(__file__).resolve().parents[2]
CONFIG = load_bola_config(ROOT / "config/bola_crapi.yaml")
BASE_URL = "http://crapi-web:80"
EFFECTIVE = effective_bola_config(CONFIG, BASE_URL)
LOGIN_URL = BASE_URL + "/identity/api/auth/login"
OBJECTS_URL = BASE_URL + "/identity/api/v2/vehicle/vehicles"
OWNER_OBJECT_ID = "1929186d-8b67-4163-a208-de52a41f7301"
READ_URL = f"{BASE_URL}/identity/api/v2/vehicle/{OWNER_OBJECT_ID}/location"

OWNER_EMAIL = "owner-canary@example.com"
OWNER_PASSWORD = "OwnerCanaryPassword!1"
ATTACKER_EMAIL = "attacker-canary@example.com"
ATTACKER_PASSWORD = "AttackerCanaryPassword!2"

ENV = {
    "CRAPI_BOLA_OWNER_EMAIL": OWNER_EMAIL,
    "CRAPI_BOLA_OWNER_PASSWORD": OWNER_PASSWORD,
    "CRAPI_BOLA_ATTACKER_EMAIL": ATTACKER_EMAIL,
    "CRAPI_BOLA_ATTACKER_PASSWORD": ATTACKER_PASSWORD,
}
SECRETS = [
    OWNER_EMAIL,
    OWNER_PASSWORD,
    ATTACKER_EMAIL,
    ATTACKER_PASSWORD,
    "OWNER-TOKEN",
    "ATTACKER-TOKEN",
]


def _json(status: int, payload: Any) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(payload).encode("utf-8"))


class FakeApi:
    """Minimal fake of the crAPI identity API used by the checker."""

    def __init__(
        self,
        *,
        attacker_read: HttpResponse | Exception | None = None,
        owner_objects: HttpResponse | Exception | None = None,
        login_override: dict[str, HttpResponse | Exception] | None = None,
    ) -> None:
        self.attacker_read = attacker_read if attacker_read is not None else _json(403, {})
        self.owner_objects = (
            owner_objects
            if owner_objects is not None
            else _json(200, [{"uuid": OWNER_OBJECT_ID, "id": 4}])
        )
        self.login_override = login_override or {}
        self.requests: list[dict[str, Any]] = []

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | Any,
        payload: Any,
    ) -> HttpResponse:
        self.requests.append(
            {"method": method, "url": url, "headers": dict(headers), "payload": payload}
        )
        if url == LOGIN_URL:
            email = payload["email"]
            if email in self.login_override:
                override = self.login_override[email]
                if isinstance(override, Exception):
                    raise override
                return override
            token = "OWNER-TOKEN" if email == OWNER_EMAIL else "ATTACKER-TOKEN"
            return _json(200, {"token": token, "type": "Bearer"})
        if url == OBJECTS_URL:
            if isinstance(self.owner_objects, Exception):
                raise self.owner_objects
            return self.owner_objects
        if url == READ_URL:
            if isinstance(self.attacker_read, Exception):
                raise self.attacker_read
            return self.attacker_read
        raise AssertionError(f"unexpected request {method} {url}")


def _assert_no_secrets(result: dict[str, Any]) -> None:
    serialized = json.dumps(result)
    for secret in SECRETS:
        assert secret not in serialized
    assert OWNER_OBJECT_ID not in serialized


@pytest.mark.parametrize("denied_status", [401, 403, 404])
def test_denied_cross_user_request_is_pass(denied_status: int) -> None:
    api = FakeApi(attacker_read=_json(denied_status, {"error": "denied"}))
    result = evaluate_bola(EFFECTIVE, ENV, api)
    assert result["outcome"] == "pass"
    assert f"status {denied_status}" in result["reason"]
    assert result["object_id_masked"] == mask_identifier(OWNER_OBJECT_ID) == "1929186d…"
    _assert_no_secrets(result)

    # Owner logs in, lists its own objects, then attacker logs in and reads by id.
    assert [(r["method"], r["url"]) for r in api.requests] == [
        ("POST", LOGIN_URL),
        ("POST", LOGIN_URL),
        ("GET", OBJECTS_URL),
        ("GET", READ_URL),
    ]
    assert api.requests[2]["headers"]["Authorization"] == "Bearer OWNER-TOKEN"
    assert api.requests[3]["headers"]["Authorization"] == "Bearer ATTACKER-TOKEN"
    assert api.requests[0]["payload"] == {"email": OWNER_EMAIL, "password": OWNER_PASSWORD}
    assert api.requests[1]["payload"] == {
        "email": ATTACKER_EMAIL,
        "password": ATTACKER_PASSWORD,
    }


def test_attacker_receiving_owner_object_is_fail_with_masked_id() -> None:
    api = FakeApi(
        attacker_read=_json(
            200,
            {
                "carId": OWNER_OBJECT_ID,
                "email": "owner-real@example.com",
                "fullName": "Owner Real Name",
                "vehicleLocation": {"id": 1, "latitude": "1.1", "longitude": "2.2"},
            },
        )
    )
    result = evaluate_bola(EFFECTIVE, ENV, api)
    assert result == {
        "outcome": "fail",
        "reason": "bola_object_disclosed",
        "status_code": 200,
        "object_id_masked": "1929186d…",
        "response_object_id_masked": "1929186d…",
        "response_fields": ["carId", "email", "fullName", "vehicleLocation"],
    }
    serialized = json.dumps(result)
    for leaked in ("owner-real@example.com", "Owner Real Name", "1.1", "2.2", *SECRETS):
        assert leaked not in serialized
    assert OWNER_OBJECT_ID not in serialized


def test_attacker_receiving_a_different_object_is_pass() -> None:
    api = FakeApi(attacker_read=_json(200, {"carId": "f89b5f21-7829-45cb-a650-299a61090378"}))
    result = evaluate_bola(EFFECTIVE, ENV, api)
    assert result["outcome"] == "pass"
    assert "different object id" in result["reason"]
    assert result["object_id_masked"] == "1929186d…"
    assert result["response_object_id_masked"] == "f89b5f21…"
    _assert_no_secrets(result)


@pytest.mark.parametrize(
    "exc",
    [TimeoutError("timed out"), TimeoutError("timed out"), urllib.error.URLError(TimeoutError())],
)
def test_timeout_is_error(exc: Exception) -> None:
    api = FakeApi(attacker_read=exc)
    result = evaluate_bola(EFFECTIVE, ENV, api)
    assert result == {"outcome": "error", "reason": "timeout"}
    _assert_no_secrets(result)


def test_generic_transport_failure_is_error() -> None:
    api = FakeApi(owner_objects=ConnectionError("reset by peer"))
    result = evaluate_bola(EFFECTIVE, ENV, api)
    assert result == {"outcome": "error", "reason": "bola_request_failed"}


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        (HttpResponse(200, b"not json"), "bola_login_failed"),
        (HttpResponse(500, b"{}"), "bola_login_failed"),
        (_json(200, {"no_token": "x"}), "bola_login_failed"),
        (TimeoutError("slow"), "timeout"),
    ],
)
def test_login_failure_is_error(override: HttpResponse | Exception, expected: str) -> None:
    api = FakeApi(login_override={OWNER_EMAIL: override})
    result = evaluate_bola(EFFECTIVE, ENV, api)
    assert result["outcome"] == "error"
    assert result["reason"] == expected
    _assert_no_secrets(result)


def test_bad_owner_objects_response_is_error() -> None:
    cases: list[tuple[HttpResponse, str]] = [
        (HttpResponse(200, b"not json"), "bola_object_setup_failed"),
        (_json(500, {}), "bola_object_setup_failed"),
        (_json(200, {"uuid": OWNER_OBJECT_ID}), "bola_object_setup_failed"),
        (_json(200, []), "bola_object_setup_failed"),
        (_json(200, [{"uuid": "../identity/api/v2/admin"}]), "bola_object_setup_failed"),
        (_json(200, [{"uuid": "x?y=1"}]), "bola_object_setup_failed"),
        (_json(200, [{"id": 12}]), "bola_object_setup_failed"),
    ]
    for response, expected in cases:
        result = evaluate_bola(EFFECTIVE, ENV, FakeApi(owner_objects=response))
        assert result["outcome"] == "error", response
        assert result["reason"] == expected
    # A path-traversal id must never produce a read request.
    api = FakeApi(owner_objects=_json(200, [{"uuid": "../admin"}]))
    evaluate_bola(EFFECTIVE, ENV, api)
    assert [r["url"] for r in api.requests] == [LOGIN_URL, LOGIN_URL, OBJECTS_URL]


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(200, b"not json"),
        _json(200, ["not", "an", "object"]),
        _json(200, {"no_id": "x"}),
        _json(500, {"carId": OWNER_OBJECT_ID}),
        _json(302, {"carId": OWNER_OBJECT_ID}),
    ],
)
def test_unexpected_or_malformed_read_response_is_error(response: HttpResponse) -> None:
    result = evaluate_bola(EFFECTIVE, ENV, FakeApi(attacker_read=response))
    assert result["outcome"] == "error"
    assert result["reason"] in {"bola_invalid_response", "bola_unexpected_status"}
    _assert_no_secrets(result)


@pytest.mark.parametrize("missing", sorted(ENV))
def test_missing_user_config_is_not_assessed(missing: str) -> None:
    env = {key: value for key, value in ENV.items() if key != missing}
    api = FakeApi()
    result = evaluate_bola(EFFECTIVE, env, api)
    assert result["outcome"] == "not_assessed"
    assert result["reason"] == "bola_user_config_missing"
    assert api.requests == []
    _assert_no_secrets(result)


def test_empty_credential_value_is_not_assessed() -> None:
    api = FakeApi()
    result = evaluate_bola(EFFECTIVE, ENV | {"CRAPI_BOLA_ATTACKER_PASSWORD": ""}, api)
    assert result["outcome"] == "not_assessed"
    assert result["reason"] == "bola_user_config_missing"
    assert "attacker" in result["detail"]
    assert api.requests == []


def test_invalid_config_is_error() -> None:
    assert evaluate_bola({}, ENV, FakeApi()) == {
        "outcome": "error",
        "reason": "bola_config_invalid",
    }


def test_main_requires_proxy_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "bola.json"
    config_path.write_text(json.dumps(EFFECTIVE), encoding="utf-8")
    output_path = tmp_path / "bola.json.out"
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(key, raising=False)
    assert main(["--config", str(config_path), "--output", str(output_path)]) == 0
    assert json.loads(output_path.read_text(encoding="utf-8")) == {
        "outcome": "not_assessed",
        "reason": "proxy_not_configured",
    }


def test_main_invalid_config_file_is_error(tmp_path: Path) -> None:
    output_path = tmp_path / "out.json"
    assert main(["--config", str(tmp_path / "missing.json"), "--output", str(output_path)]) == 0
    assert json.loads(output_path.read_text(encoding="utf-8")) == {
        "outcome": "error",
        "reason": "bola_config_invalid",
    }


def test_main_runs_through_injected_transport_and_hides_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = tmp_path / "bola.json"
    config_path.write_text(json.dumps(EFFECTIVE), encoding="utf-8")
    output_path = tmp_path / "result.json"
    api = FakeApi(attacker_read=_json(200, {"carId": OWNER_OBJECT_ID, "email": "x@example.com"}))
    monkeypatch.setattr(bola_crapi, "_urllib_request", api)
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("HTTP_PROXY", "http://egress-proxy:8080")
    assert main(["--config", str(config_path), "--output", str(output_path)]) == 0
    written = output_path.read_text(encoding="utf-8")
    result = json.loads(written)
    assert result["outcome"] == "fail"
    for secret in (*SECRETS, "x@example.com", OWNER_OBJECT_ID):
        assert secret not in written
