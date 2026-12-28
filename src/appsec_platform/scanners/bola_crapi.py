#!/usr/bin/env python3
"""crAPI BOLA checker (stdlib only; runs inside a hardened scanner container).

This module deliberately imports nothing outside the Python standard library so
the platform can execute it in the digest-pinned ``python:3.12-slim`` image on
the internal scan network. All HTTP traffic goes through the egress proxy
configured via ``HTTP_PROXY``/``HTTPS_PROXY``; the worker also re-validates
every endpoint against the allowlist with ``ScopeGuard`` before launch.

Check flow (endpoints from config/bola_crapi.yaml, confirmed against crAPI's
OpenAPI spec and the running lab):

1. sign in as the configured owner user and the attacker user;
2. list the owner's objects and pick the first object id;
3. request that object's read endpoint with the attacker's token;
4. denied (401/403/404) -> pass; 200 returning the same object id -> fail;
   anything else, timeouts, bad JSON -> error; missing credentials ->
   not_assessed.

The result JSON contains only outcome codes, HTTP statuses, masked object
identifiers (first 8 characters + "…") and response field names. It never
contains passwords, tokens or response values.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REQUEST_TIMEOUT_SECONDS = 10.0
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# Object ids come from target JSON; restrict them to a plain path segment so an
# untrusted id can never add path traversal or query segments to the read URL.
_OBJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
_MAX_RESPONSE_FIELDS = 50


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes


# request(method, url, headers, json_body_or_none) -> HttpResponse
HttpRequester = Callable[[str, str, Mapping[str, str], Mapping[str, Any] | None], HttpResponse]


def mask_identifier(value: str, *, keep: int = 8) -> str:
    """First ``keep`` characters + ellipsis; short values are fully masked."""
    if not value:
        return ""
    if len(value) <= keep:
        return "…"
    return value[:keep] + "…"


def _error(reason: str, detail: str = "") -> dict[str, Any]:
    result: dict[str, Any] = {"outcome": "error", "reason": reason}
    if detail:
        result["detail"] = detail
    return result


def _not_assessed(reason: str, detail: str = "") -> dict[str, Any]:
    result: dict[str, Any] = {"outcome": "not_assessed", "reason": reason}
    if detail:
        result["detail"] = detail
    return result


def _is_timeout(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return True
        return "timed out" in str(reason).lower()
    return "timed out" in str(exc).lower()


def _parse_json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid json") from None


def _api_path(base_url: str, endpoint: str, object_id: str | None = None) -> str:
    path = endpoint.replace("{object_id}", object_id) if object_id is not None else endpoint
    url = base_url + path
    if not url.startswith(base_url + "/"):
        raise ValueError("endpoint escapes configured base URL")
    return url


def evaluate_bola(
    config: Mapping[str, Any],
    environ: Mapping[str, str],
    request: HttpRequester,
) -> dict[str, Any]:
    """Run the BOLA check against an injected transport and environment."""
    try:
        base_url = str(config["base_url"]).rstrip("/")
        users = config["users"]
        check = config["check"]
        denied_statuses = {int(status) for status in check["expected_denied_statuses"]}
        login_url = _api_path(base_url, str(check["login_endpoint"]))
        objects_url = _api_path(base_url, str(check["owner_objects_endpoint"]))
        read_endpoint = str(check["object_read_endpoint"])
        id_field = str(check["object_id_field"])
        response_id_field = str(check["response_object_id_field"])
    except (KeyError, TypeError, ValueError):
        return _error("bola_config_invalid")

    credentials: dict[str, tuple[str, str]] = {}
    for label in ("owner", "attacker"):
        try:
            user = users[label]
            email = environ.get(str(user["email_env"]), "")
            password = environ.get(str(user["password_env"]), "")
        except (KeyError, TypeError):
            return _error("bola_config_invalid")
        if not email or not password:
            return _not_assessed("bola_user_config_missing", f"missing credentials for {label}")
        credentials[label] = (email, password)

    def call(
        method: str,
        url: str,
        *,
        token: str | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> tuple[HttpResponse | None, dict[str, Any] | None]:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if payload is not None:
            headers["Content-Type"] = "application/json"
        try:
            return request(method, url, headers, payload), None
        except Exception as exc:  # noqa: BLE001 - transport errors become outcome codes
            if _is_timeout(exc):
                return None, _error("timeout")
            return None, _error("bola_request_failed")

    def login(label: str) -> tuple[str | None, dict[str, Any] | None]:
        email, password = credentials[label]
        response, failure = call("POST", login_url, payload={"email": email, "password": password})
        if failure is not None:
            return None, failure
        assert response is not None
        if response.status != 200:
            return None, _error("bola_login_failed", f"{label} status {response.status}")
        try:
            body = _parse_json(response.body)
        except ValueError:
            return None, _error("bola_login_failed", f"{label} invalid response")
        token = body.get("token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            return None, _error("bola_login_failed", f"{label} missing token")
        return token, None

    owner_token, failure = login("owner")
    if failure is not None:
        return failure
    attacker_token, failure = login("attacker")
    if failure is not None:
        return failure
    assert owner_token is not None and attacker_token is not None

    response, failure = call("GET", objects_url, token=owner_token)
    if failure is not None:
        return failure
    assert response is not None
    if response.status != 200:
        return _error("bola_object_setup_failed", f"owner objects status {response.status}")
    try:
        objects = _parse_json(response.body)
    except ValueError:
        return _error("bola_object_setup_failed", "owner objects invalid response")
    if not isinstance(objects, list):
        return _error("bola_object_setup_failed", "owner objects not a list")
    object_id: str | None = None
    for item in objects:
        if isinstance(item, dict):
            candidate = item.get(id_field)
            if isinstance(candidate, str) and _OBJECT_ID_RE.match(candidate):
                object_id = candidate
                break
    if object_id is None:
        return _error("bola_object_setup_failed", "owner has no valid objects")
    masked_object_id = mask_identifier(object_id)

    read_url = _api_path(base_url, read_endpoint, object_id)
    response, failure = call("GET", read_url, token=attacker_token)
    if failure is not None:
        return failure
    assert response is not None
    if response.status in denied_statuses:
        return {
            "outcome": "pass",
            "reason": f"bola_object_access_denied (status {response.status})",
            "status_code": response.status,
            "object_id_masked": masked_object_id,
        }
    if response.status != 200:
        return _error("bola_unexpected_status", f"status {response.status}")
    try:
        body = _parse_json(response.body)
    except ValueError:
        return _error("bola_invalid_response", "invalid json")
    if not isinstance(body, dict):
        return _error("bola_invalid_response", "response is not an object")
    response_id = body.get(response_id_field)
    if not isinstance(response_id, str) or not response_id:
        return _error("bola_invalid_response", "response object id missing")
    fields = sorted(key for key in body if isinstance(key, str) and _FIELD_NAME_RE.match(key))[
        :_MAX_RESPONSE_FIELDS
    ]
    if response_id != object_id:
        return {
            "outcome": "pass",
            "reason": "bola_object_not_disclosed (different object id)",
            "status_code": 200,
            "object_id_masked": masked_object_id,
            "response_object_id_masked": mask_identifier(response_id),
        }
    return {
        "outcome": "fail",
        "reason": "bola_object_disclosed",
        "status_code": 200,
        "object_id_masked": masked_object_id,
        "response_object_id_masked": mask_identifier(response_id),
        "response_fields": fields,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses as HTTPError instead of following redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _opener() -> urllib.request.OpenerDirector:
    # ProxyHandler() with no arguments reads HTTP_PROXY/HTTPS_PROXY from the
    # environment (set by the worker's hardened docker invocation).
    return urllib.request.build_opener(urllib.request.ProxyHandler(), _NoRedirect())


def _urllib_request(
    method: str,
    url: str,
    headers: Mapping[str, str],
    payload: Mapping[str, Any] | None,
) -> HttpResponse:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    # URL scheme/host come from the validated base URL and config endpoints.
    request = urllib.request.Request(  # noqa: S310 - validated http(s) URL from config
        url, data=data, method=method
    )
    for name, value in headers.items():
        request.add_header(name, value)
    try:
        # URL scheme/host come from the validated base URL and config endpoints.
        with _opener().open(  # noqa: S310 - validated http(s) URL from config
            request, timeout=REQUEST_TIMEOUT_SECONDS
        ) as response:
            return HttpResponse(status=response.status, body=response.read())
    except urllib.error.HTTPError as exc:
        return HttpResponse(status=exc.code, body=exc.read())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="crAPI BOLA checker")
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    output_path = Path(args.output)
    try:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        result: dict[str, Any] = _error("bola_config_invalid")
    else:
        if not (os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")):
            result = _not_assessed("proxy_not_configured")
        else:
            result = evaluate_bola(config, os.environ, _urllib_request)
    output_path.write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
