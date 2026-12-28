"""ZAP baseline adapter tests using JSON captured from the pinned ZAP 2.17.1 container."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from appsec_platform.findings.redact import EVIDENCE_KEYS, load_redactor
from appsec_platform.findings.schema import TargetRef
from appsec_platform.scanners.zap import parse_zap_output

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/scanners/zap"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
REDACTOR = load_redactor(ROOT / "config/redaction.yaml")
TARGET = TargetRef(target_id="lab-juice-shop", scheme="http", host="juice-shop", port=3000)
PROXY_URL = "http://egress-proxy:8080"


def _parse(
    output: bytes | str | None,
    exit_code: int | None,
    *,
    timed_out: bool = False,
    stdout: str = "",
    proxy_url: str = PROXY_URL,
    target: TargetRef = TARGET,
):
    return parse_zap_output(
        output,
        exit_code=exit_code,
        timed_out=timed_out,
        target=target,
        scan_run_id="01900000-0000-7000-8000-0000000000ab",
        tool_version="2.17.1",
        redactor=REDACTOR,
        stdout=stdout,
        proxy_url=proxy_url,
    )


def _juice_shop() -> dict[str, Any]:
    return json.loads((FIXTURES / "juice-shop-baseline.json").read_text(encoding="utf-8"))


def test_juice_shop_baseline_fixture_reports_alerts() -> None:
    raw = (FIXTURES / "juice-shop-baseline.json").read_bytes()
    outcome = _parse(raw, 2)
    assert outcome.run_status == "completed"
    assert outcome.check_status == "FAIL"
    assert outcome.exit_code == 2
    # Three alerts with five recorded instances each in the captured report.
    assert len(outcome.findings) == 15
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in outcome.findings:
        grouped.setdefault(finding["sources"][0]["rule_id"], []).append(finding)
    assert set(grouped) == {"10038", "10098", "10109"}
    assert {rule: len(items) for rule, items in grouped.items()} == {
        "10038": 5,
        "10098": 5,
        "10109": 5,
    }

    csp = grouped["10038"][0]
    assert csp["title"] == "Content Security Policy (CSP) Header Not Set"
    assert csp["severity"] == "medium"
    assert csp["confidence"] == "high"
    assert csp["cwe"] == [693]
    assert csp["location"] == {
        "kind": "endpoint",
        "url": "http://juice-shop:3000/",
        "method": "GET",
    }
    assert {item["location"]["url"] for item in grouped["10038"]} == {
        "http://juice-shop:3000/",
        "http://juice-shop:3000/ftp",
        "http://juice-shop:3000/ftp/quarantine",
        "http://juice-shop:3000/sitemap.xml",
    }
    assert csp["target"] == {
        "target_id": "lab-juice-shop",
        "scheme": "http",
        "host": "juice-shop",
        "port": 3000,
    }
    assert csp["sources"] == [
        {
            "tool": "zap",
            "tool_version": "2.17.1",
            "rule_id": "10038",
            "scan_run_id": "01900000-0000-7000-8000-0000000000ab",
            "finding_id": csp["id"],
        }
    ]
    assert csp["references"]
    assert all(ref.startswith(("http://", "https://")) for ref in csp["references"])
    assert set(csp["evidence"]) <= EVIDENCE_KEYS

    cross_domain = grouped["10098"][0]
    assert cross_domain["severity"] == "medium"
    assert cross_domain["confidence"] == "medium"
    assert cross_domain["cwe"] == [264]
    info = grouped["10109"][0]
    assert info["severity"] == "info"
    assert info["cwe"] == []

    for finding in outcome.findings:
        assert list(VALIDATOR.iter_errors(finding)) == []


def test_fingerprints_are_stable_for_same_alert_instance() -> None:
    raw = (FIXTURES / "juice-shop-baseline.json").read_bytes()
    first = _parse(raw, 2)
    second = _parse(raw, 2)
    assert sorted(f["fingerprint"] for f in first.findings) == sorted(
        f["fingerprint"] for f in second.findings
    )
    # Instances pointing at the same normalized endpoint (for example
    # "http://host:3000" and "http://host:3000/") share a fingerprint so the
    # same alert is not reported twice across runs; 15 instances collapse to 13.
    assert len({f["fingerprint"] for f in first.findings}) == 13


def test_clean_fixture_is_pass() -> None:
    raw = (FIXTURES / "clean.json").read_bytes()
    outcome = _parse(raw, 0)
    assert (outcome.run_status, outcome.check_status, outcome.exit_code) == (
        "completed",
        "PASS",
        0,
    )
    assert outcome.reason == "no alerts"
    assert outcome.findings == []


def test_info_only_alerts_with_exit_zero_are_findings_not_errors() -> None:
    payload = _juice_shop()
    site = payload["site"][0]
    site["alerts"] = [alert for alert in site["alerts"] if alert["pluginid"] == "10109"]
    outcome = _parse(json.dumps(payload), 0)
    assert outcome.check_status == "FAIL"
    assert outcome.exit_code == 0
    assert len(outcome.findings) == 5
    assert {finding["severity"] for finding in outcome.findings} == {"info"}


def test_warn_alert_with_exit_zero_is_error() -> None:
    payload = _juice_shop()
    site = payload["site"][0]
    site["alerts"] = [alert for alert in site["alerts"] if alert["pluginid"] == "10038"]
    outcome = _parse(json.dumps(payload), 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "zap_exit_code_mismatch",
    )


def test_exit_one_or_two_without_alerts_is_error() -> None:
    clean = (FIXTURES / "clean.json").read_bytes()
    for code in (1, 2):
        outcome = _parse(clean, code)
        assert (outcome.run_status, outcome.check_status, outcome.reason) == (
            "error",
            "ERROR",
            f"no_alerts_with_exit_{code}",
        )


def test_exit_three_without_proxy_failure_is_error() -> None:
    outcome = _parse(None, 3, stdout="Using the Automation Framework\nsomething else failed\n")
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "zap_exit_code_3",
    )


def test_proxy_connection_refused_is_not_assessed() -> None:
    stdout = (FIXTURES / "proxy_refused.stdout.log").read_text(encoding="utf-8")
    # The captured log points at port 18080; the worker passes the configured URL.
    outcome = _parse(None, 3, stdout=stdout, proxy_url="http://egress-proxy:18080")
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "proxy_unavailable",
    )
    assert outcome.findings == []


def test_proxy_dns_failure_is_not_assessed_even_if_proxy_url_differs() -> None:
    stdout = (FIXTURES / "proxy_dns_failed.stdout.log").read_text(encoding="utf-8")
    outcome = _parse(None, 3, stdout=stdout, proxy_url=PROXY_URL)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "proxy_unavailable",
    )


def test_proxy_message_with_report_present_is_error() -> None:
    stdout = (FIXTURES / "proxy_dns_failed.stdout.log").read_text(encoding="utf-8")
    payload = json.dumps({"site": [{"@name": "http://x", "alerts": []}]})
    outcome = _parse(payload, 3, stdout=stdout)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "zap_exit_code_3",
    )


def test_timeout_is_error() -> None:
    raw = (FIXTURES / "clean.json").read_bytes()
    outcome = _parse(raw, None, timed_out=True)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "timeout",
    )


def test_missing_or_invalid_report_is_error() -> None:
    missing = _parse(None, 2)
    assert (missing.run_status, missing.check_status, missing.reason) == (
        "error",
        "ERROR",
        "missing_output",
    )
    invalid_json = _parse(b"{not json", 2)
    assert (invalid_json.run_status, invalid_json.check_status, invalid_json.reason) == (
        "error",
        "ERROR",
        "invalid_output",
    )
    for payload in (
        b"[]",
        json.dumps({"site": []}),
        json.dumps({"site": [{"alerts": "nope"}]}),
        json.dumps({"site": [{"alerts": [{"pluginid": "1"}]}]}),
        json.dumps({"site": [{"alerts": [{"pluginid": "1", "alert": "x", "instances": []}]}]}),
        json.dumps(
            {
                "site": [
                    {
                        "alerts": [
                            {
                                "pluginid": "1",
                                "alert": "x",
                                "instances": [{"uri": "file:///etc/passwd", "method": "GET"}],
                            }
                        ]
                    }
                ]
            }
        ),
    ):
        outcome = _parse(payload, 2)
        assert (outcome.run_status, outcome.check_status, outcome.reason) == (
            "error",
            "ERROR",
            "invalid_output",
        ), payload


def test_evidence_is_redacted_capped_and_query_strings_dropped() -> None:
    payload = copy.deepcopy(_juice_shop())
    site = payload["site"][0]
    alert = next(item for item in site["alerts"] if item["pluginid"] == "10038")
    site["alerts"] = [alert]
    instance = copy.deepcopy(alert["instances"][0])
    instance["uri"] = "http://juice-shop:3000/?token=CANARYQUERYTOKEN"
    instance["method"] = "post"
    instance["evidence"] = (
        "Authorization: Bearer CANARYBEARERTOKEN123456\n"
        "Cookie: session=CANARYCOOKIE; email canary@example.com\n" + ("x" * 10_000)
    )
    alert["instances"] = [instance]
    alert["desc"] = "Contact canary@example.com with password=CANARYSECRET for details."
    alert["otherinfo"] = "proxy token=CANARYOTHERTOKEN " + ("y" * 10_000)
    alert["attack"] = "z" * 10_000

    outcome = _parse(json.dumps(payload), 2)
    assert outcome.check_status == "FAIL"
    finding = outcome.findings[0]
    serialized = json.dumps(finding)
    for canary in (
        "CANARYQUERYTOKEN",
        "CANARYBEARERTOKEN123456",
        "CANARYCOOKIE",
        "canary@example.com",
        "CANARYSECRET",
        "CANARYOTHERTOKEN",
    ):
        assert canary not in serialized
    assert finding["location"] == {
        "kind": "endpoint",
        "url": "http://juice-shop:3000/",
        "method": "POST",
    }
    assert finding["evidence"]["notes"].endswith("…[truncated]")
    assert len(finding["evidence"]["notes"].encode("utf-8")) <= 4096
    assert list(VALIDATOR.iter_errors(finding)) == []
