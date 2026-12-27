"""Trivy adapter tests using JSON captured from the pinned Trivy 0.77.0 container."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from appsec_platform.findings.schema import TargetRef
from appsec_platform.scanners.trivy import parse_trivy_output

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/scanners/trivy"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
TARGET = TargetRef(target_id="lab-juice-shop", scheme="http", host="juice-shop", port=3000)
RUN_ID = "01900000-0000-7000-8000-0000000000bb"


def _parse(output: bytes | str | None, exit_code: int | None, *, timed_out: bool = False):
    return parse_trivy_output(
        output,
        exit_code=exit_code,
        timed_out=timed_out,
        target=TARGET,
        scan_run_id=RUN_ID,
        tool_version="0.77.0",
    )


def test_vulnerable_lockfile_reports_findings() -> None:
    outcome = _parse((FIXTURES / "vulnerable.json").read_bytes(), 0)
    assert outcome.run_status == "completed"
    assert outcome.check_status == "FAIL"
    assert outcome.exit_code == 0
    assert len(outcome.findings) == 54
    assert len({f["fingerprint"] for f in outcome.findings}) == 54

    django = next(
        f
        for f in outcome.findings
        if "CVE-2019-14234" in f["title"] and f["location"]["package"]["name"] == "django"
    )
    assert django["severity"] == "critical"
    assert django["cwe"] == [89]
    assert django["cvss"] == {
        "version": "3.x",
        "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "base_score": 9.8,
    }
    assert django["location"] == {
        "kind": "dependency",
        "file_path": "requirements.txt",
        "package": {
            "ecosystem": "pip",
            "name": "django",
            "version": "2.2.0",
            "fixed_version": "1.11.23, 2.1.11, 2.2.4",
        },
    }
    assert django["sources"] == [
        {
            "tool": "trivy",
            "tool_version": "0.77.0",
            "rule_id": "CVE-2019-14234",
            "scan_run_id": RUN_ID,
            "finding_id": django["id"],
        }
    ]
    assert django["references"][0].startswith("https://")
    assert "2.2.4" in (django["remediation"] or "")
    assert django["confidence"] == "unknown"
    for finding in outcome.findings:
        assert list(VALIDATOR.iter_errors(finding)) == []


def test_clean_lockfile_passes() -> None:
    outcome = _parse((FIXTURES / "clean.json").read_bytes(), 0)
    assert outcome.run_status == "completed"
    assert outcome.check_status == "PASS"
    assert outcome.findings == []


def test_empty_results_payload_passes() -> None:
    outcome = _parse('{"SchemaVersion": 2, "Results": null}', 0)
    assert (outcome.run_status, outcome.check_status) == ("completed", "PASS")


def test_nonzero_exit_is_error() -> None:
    outcome = _parse((FIXTURES / "clean.json").read_bytes(), 1)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "trivy_exit_code_1",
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
        b'{"SchemaVersion": 2, "Results": "nope"}',
        b'{"SchemaVersion": 2, "Results": [{}]}',
        (
            b'{"SchemaVersion": 2, "Results": [{"Target": "requirements.txt", '
            b'"Vulnerabilities": {}}]}'
        ),
        (
            b'{"SchemaVersion": 2, "Results": [{"Target": "requirements.txt", '
            b'"Vulnerabilities": [{"VulnerabilityID": "X"}]}]}'
        ),
        (
            b'{"SchemaVersion": 2, "Results": [{"Target": "requirements.txt", '
            b'"Vulnerabilities": ["x"]}]}'
        ),
    ],
)
def test_invalid_payloads_are_errors(payload: bytes) -> None:
    outcome = _parse(payload, 0)
    assert (outcome.run_status, outcome.check_status) == ("error", "ERROR")


def test_missing_fixed_version_gives_no_fixed_advice() -> None:
    payload = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-0000-0001",
                        "PkgName": "demo",
                        "InstalledVersion": "1.0.0",
                        "Severity": "MEDIUM",
                    }
                ],
            }
        ],
    }
    outcome = _parse(json.dumps(payload), 0)
    assert outcome.check_status == "FAIL"
    finding = outcome.findings[0]
    assert finding["location"]["package"]["fixed_version"] is None
    assert finding["severity"] == "medium"
    assert "No fixed version" in (finding["remediation"] or "")
    assert list(VALIDATOR.iter_errors(finding)) == []
