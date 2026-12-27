"""Semgrep adapter tests using JSON captured from the pinned Semgrep 1.189.0 container."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from appsec_platform.findings.schema import TargetRef
from appsec_platform.scanners.semgrep import parse_semgrep_output

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/scanners/semgrep"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
TARGET = TargetRef(target_id="lab-juice-shop", scheme="http", host="juice-shop", port=3000)


def _parse(output: bytes | str | None, exit_code: int | None, *, timed_out: bool = False):
    return parse_semgrep_output(
        output,
        exit_code=exit_code,
        timed_out=timed_out,
        target=TARGET,
        scan_run_id="01900000-0000-7000-8000-0000000000aa",
        tool_version="1.189.0",
    )


def test_vulnerable_fixture_reports_two_findings() -> None:
    raw = (FIXTURES / "vulnerable.json").read_bytes()
    outcome = _parse(raw, 1)
    assert outcome.run_status == "completed"
    assert outcome.check_status == "FAIL"
    assert outcome.exit_code == 1
    assert len(outcome.findings) == 2
    by_rule = {finding["sources"][0]["rule_id"]: finding for finding in outcome.findings}
    assert set(by_rule) == {"python-subprocess-shell-true", "python-eval-untrusted"}

    shell = by_rule["python-subprocess-shell-true"]
    assert shell["severity"] == "high"
    assert shell["cwe"] == [78]
    assert shell["location"] == {"kind": "file", "file_path": "app.py", "line": 7, "column": 12}
    assert shell["target"] == {
        "target_id": "lab-juice-shop",
        "scheme": "http",
        "host": "juice-shop",
        "port": 3000,
    }
    assert shell["sources"] == [
        {
            "tool": "semgrep",
            "tool_version": "1.189.0",
            "rule_id": "python-subprocess-shell-true",
            "scan_run_id": "01900000-0000-7000-8000-0000000000aa",
            "finding_id": shell["id"],
        }
    ]
    assert shell["references"] == ["https://cwe.mitre.org/data/definitions/78.html"]
    assert shell["remediation"] is None
    assert "shell=True" in shell["description"]

    ev = by_rule["python-eval-untrusted"]
    assert ev["severity"] == "medium"
    assert ev["cwe"] == [95]
    assert ev["location"]["line"] == 11

    for finding in outcome.findings:
        assert list(VALIDATOR.iter_errors(finding)) == []


def test_vulnerable_payload_reordered_results_keep_same_fingerprints() -> None:
    payload = json.loads((FIXTURES / "vulnerable.json").read_text(encoding="utf-8"))
    payload["results"] = list(reversed(payload["results"]))
    first = _parse((FIXTURES / "vulnerable.json").read_bytes(), 1)
    second = _parse(json.dumps(payload), 1)
    assert sorted(f["fingerprint"] for f in first.findings) == sorted(
        f["fingerprint"] for f in second.findings
    )
    assert len({f["fingerprint"] for f in first.findings}) == 2


def test_clean_fixture_passes() -> None:
    raw = (FIXTURES / "clean.json").read_bytes()
    outcome = _parse(raw, 0)
    assert outcome.run_status == "completed"
    assert outcome.check_status == "PASS"
    assert outcome.findings == []
    assert outcome.exit_code == 0


@pytest.mark.parametrize("exit_code", [2, 3, 4, 5, 7, 8, 13, 137, 143])
def test_unexpected_exit_codes_are_errors(exit_code: int) -> None:
    raw = (FIXTURES / "clean.json").read_bytes()
    outcome = _parse(raw, exit_code)
    assert outcome.run_status == "error"
    assert outcome.check_status == "ERROR"
    assert outcome.reason == f"semgrep_exit_code_{exit_code}"
    assert outcome.findings == []


def test_nonzero_exit_without_output_is_error() -> None:
    outcome = _parse(b"", 2)
    assert (outcome.run_status, outcome.check_status) == ("error", "ERROR")
    assert outcome.reason == "semgrep_exit_code_2"


def test_zero_exit_with_empty_output_is_error() -> None:
    outcome = _parse(b"", 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "invalid_output",
    )


def test_timeout_is_error() -> None:
    outcome = _parse(None, None, timed_out=True)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "timeout",
    )


def test_missing_output_is_error() -> None:
    outcome = _parse(None, 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "missing_output",
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b"[]",
        b"{}",
        b'{"results": {}, "errors": []}',
        b'{"results": [{"check_id": "x"}], "errors": []}',
        (
            b'{"results": [{"check_id": "x", "path": "a.py", '
            b'"start": {"line": 0}, "extra": {}}], "errors": []}'
        ),
        b'{"results": [], "errors": []} trailing',
    ],
)
def test_invalid_payloads_are_errors(payload: bytes) -> None:
    outcome = _parse(payload, 0)
    assert (outcome.run_status, outcome.check_status) == ("error", "ERROR")


def test_semgrep_reported_errors_are_errors() -> None:
    payload = json.loads((FIXTURES / "clean.json").read_text(encoding="utf-8"))
    payload["errors"] = [{"message": "parse error"}]
    outcome = _parse(json.dumps(payload), 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "semgrep_reported_errors",
    )


def test_exit_zero_with_findings_is_error() -> None:
    outcome = _parse((FIXTURES / "vulnerable.json").read_bytes(), 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "unexpected_findings_with_exit_0",
    )


def test_exit_one_without_findings_is_error() -> None:
    outcome = _parse((FIXTURES / "clean.json").read_bytes(), 1)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "no_findings_with_exit_1",
    )


def test_path_outside_source_root_never_escapes() -> None:
    payload = json.loads((FIXTURES / "vulnerable.json").read_text(encoding="utf-8"))
    payload["results"] = payload["results"][:1]
    payload["results"][0]["path"] = "/src/../../etc/passwd"
    outcome = _parse(json.dumps(payload), 1)
    assert outcome.findings[0]["location"]["file_path"] == "passwd"
