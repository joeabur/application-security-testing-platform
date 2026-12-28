"""Nuclei adapter, template allowlist and fixture tests (captured Nuclei 3.11.1 output)."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

from appsec_platform.findings.redact import EVIDENCE_KEYS, load_redactor
from appsec_platform.findings.schema import TargetRef
from appsec_platform.scanners.nuclei import (
    NucleiAllowlistError,
    parse_nuclei_output,
    resolve_nuclei_templates,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/scanners/nuclei"
TEMPLATES = ROOT / "rules/nuclei"
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
REDACTOR = load_redactor(ROOT / "config/redaction.yaml")
TARGET = TargetRef(target_id="lab-scope-fixture", scheme="http", host="test-target", port=8000)


def _parse(
    output: bytes | str | None,
    exit_code: int | None,
    *,
    timed_out: bool = False,
    stdout: str = "",
    target: TargetRef = TARGET,
):
    return parse_nuclei_output(
        output,
        exit_code=exit_code,
        timed_out=timed_out,
        target=target,
        scan_run_id="01900000-0000-7000-8000-0000000000ac",
        tool_version="3.11.1",
        redactor=REDACTOR,
        stdout=stdout,
    )


def _finding() -> dict[str, Any]:
    line = (FIXTURES / "trigger.jsonl").read_text(encoding="utf-8").strip()
    return json.loads(line)


def test_trigger_fixture_becomes_finding() -> None:
    raw = (FIXTURES / "trigger.jsonl").read_bytes()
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
    assert finding["title"] == "Lab Fixture OK Marker"
    assert finding["description"].startswith("Harmless lab-only check")
    assert finding["severity"] == "low"
    assert finding["confidence"] == "unknown"
    assert finding["cwe"] == []
    assert finding["cvss"] is None
    assert finding["location"] == {
        "kind": "endpoint",
        "url": "http://test-target:8000/ok",
        "method": "GET",
    }
    assert finding["target"] == {
        "target_id": "lab-scope-fixture",
        "scheme": "http",
        "host": "test-target",
        "port": 8000,
    }
    assert finding["sources"] == [
        {
            "tool": "nuclei",
            "tool_version": "3.11.1",
            "rule_id": "lab-fixture-ok",
            "scan_run_id": "01900000-0000-7000-8000-0000000000ac",
            "finding_id": finding["id"],
        }
    ]
    assert set(finding["evidence"]) <= EVIDENCE_KEYS
    notes = finding["evidence"]["notes"]
    assert "template: lab-fixture-ok" in notes
    assert "tags: lab, fixture" in notes
    assert "request_redacted" in finding["evidence"]
    assert "response_redacted" in finding["evidence"]


def test_trigger_fixture_fingerprint_is_deterministic() -> None:
    raw = (FIXTURES / "trigger.jsonl").read_bytes()
    first = _parse(raw, 0)
    second = _parse(raw, 0)
    assert first.findings[0]["fingerprint"] == second.findings[0]["fingerprint"]


def test_clean_fixture_is_pass() -> None:
    raw = (FIXTURES / "clean.jsonl").read_bytes()
    assert raw == b""
    outcome = _parse(raw, 0)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "completed",
        "PASS",
        "no findings",
    )
    assert outcome.findings == []


def test_nonzero_exit_is_error() -> None:
    outcome = _parse(None, 1, stdout="[FTL] Could not run nuclei: something broke\n")
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "nuclei_exit_code_1",
    )
    # Findings from a crashed run are never trusted as a completed result.
    with_findings = _parse((FIXTURES / "trigger.jsonl").read_bytes(), 1)
    assert (with_findings.run_status, with_findings.check_status) == ("error", "ERROR")


def test_proxy_dead_output_is_not_assessed() -> None:
    stdout = (FIXTURES / "proxy_down.log").read_text(encoding="utf-8")
    outcome = _parse(None, 1, stdout=stdout)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "proxy_unavailable",
    )


def test_timeout_is_error() -> None:
    outcome = _parse((FIXTURES / "clean.jsonl").read_bytes(), None, timed_out=True)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "timeout",
    )


def test_missing_or_malformed_output_is_error() -> None:
    for raw in (
        None,
        b"\xff\xfe",
        b"{not json\n",
        b"[]\n",
        b'{"info": {"name": "x", "severity": "low"}}\n',
        b'{"template-id": "lab-fixture-ok", "info": "not-an-object"}\n',
        b'{"template-id": "lab-fixture-ok", "info": {"name": "x"}, "matched-at": "not-a-url"}\n',
        b'{"template-id": "lab-fixture-ok", "info": {"name": "x"}, "matched-at": "ftp://x/y"}\n',
    ):
        expected = "missing_output" if raw is None else "invalid_output"
        outcome = _parse(raw, 0)
        assert (outcome.run_status, outcome.check_status, outcome.reason) == (
            "error",
            "ERROR",
            expected,
        ), raw


def test_request_and_response_evidence_are_redacted_and_capped() -> None:
    item = _finding()
    item["request"] = (
        "GET /ok?token=CANARYQUERY HTTP/1.1\r\n"
        "Host: test-target:8000\r\n"
        "Authorization: Bearer CANARYBEARERTOKEN123456\r\n"
        "Cookie: session=CANARYCOOKIE\r\n\r\n"
        '{"password": "CANARYPASSWORD"}'
    )
    item["response"] = (
        "HTTP/1.1 200 OK\r\n"
        "Set-Cookie: session=CANARYSETCOOKIE; HttpOnly\r\n\r\n"
        '{"email": "canary@example.com", "body": "' + ("y" * 9000) + '"}'
    )
    item["info"]["description"] = "Reach canary@example.com for details."
    item["info"]["remediation"] = "Rotate password=CANARYREMEDIATION now."
    item["extracted-results"] = ["canary@example.com"]
    item["url"] = "http://test-target:8000/ok?secret=CANARYURLQUERY"
    item["matched-at"] = "http://test-target:8000/ok?secret=CANARYURLQUERY"

    outcome = _parse(json.dumps(item) + "\n", 0)
    assert outcome.check_status == "FAIL"
    finding = outcome.findings[0]
    serialized = json.dumps(finding)
    for canary in (
        "CANARYQUERY",
        "CANARYBEARERTOKEN123456",
        "CANARYCOOKIE",
        "CANARYPASSWORD",
        "CANARYSETCOOKIE",
        "canary@example.com",
        "CANARYREMEDIATION",
        "CANARYURLQUERY",
    ):
        assert canary not in serialized
    assert finding["location"]["url"] == "http://test-target:8000/ok"
    assert finding["location"]["method"] == "GET"
    for key in ("request_redacted", "response_redacted"):
        assert len(finding["evidence"][key].encode("utf-8")) <= 4096
    assert finding["evidence"]["response_redacted"].endswith("…[truncated]")
    assert len(finding["evidence"]["notes"].encode("utf-8")) <= 4096
    assert "extracted: [REDACTED_EMAIL]" in finding["evidence"]["notes"]
    assert list(VALIDATOR.iter_errors(finding)) == []


def test_method_is_parsed_from_request_line_and_cwe_from_classification() -> None:
    item = _finding()
    item["request"] = "POST /ok HTTP/1.1\r\nHost: test-target:8000\r\n\r\n"
    item["info"]["classification"] = {
        "cwe-id": ["CWE-79", "CWE-200"],
        "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cvss-score": 6.1,
    }
    item["info"]["severity"] = "HIGH"
    item["info"]["remediation"] = "Encode output."
    item["matcher-name"] = "ok-body"
    outcome = _parse(json.dumps(item) + "\n", 0)
    finding = outcome.findings[0]
    assert finding["location"]["method"] == "POST"
    assert finding["severity"] == "high"
    assert finding["cwe"] == [79, 200]
    assert finding["cvss"] == {
        "version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "base_score": 6.1,
    }
    assert finding["remediation"] == "Encode output."
    assert "matcher: ok-body" in finding["evidence"]["notes"]
    # A different method yields a different fingerprint for the same template/endpoint.
    get_outcome = _parse((FIXTURES / "trigger.jsonl").read_bytes(), 0)
    assert finding["fingerprint"] != get_outcome.findings[0]["fingerprint"]


# ------------------------------------------------------------------ allowlist


def _write_allowlist(
    directory: Path,
    entries: list[dict[str, Any]],
    *,
    extra: dict[str, Any] | None = None,
) -> Path:
    payload: dict[str, Any] = {"version": 1, "templates": entries}
    if extra:
        payload.update(extra)
    path = directory / "allowlist.yaml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _entry_for(path: Path, *, template_id: str | None = None) -> dict[str, Any]:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    content = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {
        "id": template_id or content["id"],
        "file": path.name,
        "sha256": digest,
        "reviewed": "2026-12-27",
        "reason": "unit-test reviewed template",
    }


def test_real_allowlist_resolves_the_reviewed_template_only() -> None:
    templates = resolve_nuclei_templates(TEMPLATES / "allowlist.yaml")
    assert [template.id for template in templates] == ["lab-fixture-ok"]
    assert templates[0].path == (TEMPLATES / "lab-fixture-ok.yaml").resolve()
    assert (
        templates[0].sha256
        == hashlib.sha256((TEMPLATES / "lab-fixture-ok.yaml").read_bytes()).hexdigest()
    )


def test_unlisted_template_in_directory_is_ignored(tmp_path: Path) -> None:
    reviewed = tmp_path / "lab-fixture-ok.yaml"
    shutil.copy(TEMPLATES / "lab-fixture-ok.yaml", reviewed)
    (tmp_path / "unreviewed.yaml").write_text(
        "id: unreviewed\ninfo:\n  name: x\n  severity: low\nhttp:\n  - method: GET\n"
        '    path: ["{{BaseURL}}"]\n',
        encoding="utf-8",
    )
    allowlist = _write_allowlist(tmp_path, [_entry_for(reviewed)])
    resolved = resolve_nuclei_templates(allowlist)
    assert [template.id for template in resolved] == ["lab-fixture-ok"]


def test_tampered_template_is_rejected(tmp_path: Path) -> None:
    reviewed = tmp_path / "lab-fixture-ok.yaml"
    shutil.copy(TEMPLATES / "lab-fixture-ok.yaml", reviewed)
    allowlist = _write_allowlist(tmp_path, [_entry_for(reviewed)])
    reviewed.write_text(reviewed.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
    with pytest.raises(NucleiAllowlistError, match="sha256 mismatch"):
        resolve_nuclei_templates(allowlist)


def test_missing_template_file_is_rejected(tmp_path: Path) -> None:
    reviewed = tmp_path / "lab-fixture-ok.yaml"
    shutil.copy(TEMPLATES / "lab-fixture-ok.yaml", reviewed)
    allowlist = _write_allowlist(tmp_path, [_entry_for(reviewed)])
    reviewed.unlink()
    with pytest.raises(NucleiAllowlistError, match="missing"):
        resolve_nuclei_templates(allowlist)


def test_allowlist_id_must_match_template_content(tmp_path: Path) -> None:
    reviewed = tmp_path / "lab-fixture-ok.yaml"
    shutil.copy(TEMPLATES / "lab-fixture-ok.yaml", reviewed)
    entry = _entry_for(reviewed)
    entry["id"] = "different-id"
    allowlist = _write_allowlist(tmp_path, [entry])
    with pytest.raises(NucleiAllowlistError, match="id does not match"):
        resolve_nuclei_templates(allowlist)


@pytest.mark.parametrize(
    "content",
    [
        "id: dns-only\ninfo:\n  name: x\n  severity: low\ndns:\n  - name: '{{FQDN}}'\n",
        "id: http-plus-code\ninfo:\n  name: x\n  severity: low\nhttp:\n  - method: GET\n"
        "    path: [\"{{BaseURL}}\"]\ncode:\n  - engine: sh\n    source: 'true'\n",
        "id: callback\ninfo:\n  name: x\n  severity: low\nhttp:\n  - method: GET\n"
        '    path: ["{{BaseURL}}/{{interactsh-url}}"]\n',
    ],
)
def test_only_plain_http_templates_without_callbacks_are_allowed(
    tmp_path: Path, content: str
) -> None:
    template = tmp_path / "template.yaml"
    template.write_text(content, encoding="utf-8")
    entry = _entry_for(template)
    allowlist = _write_allowlist(tmp_path, [entry])
    with pytest.raises(NucleiAllowlistError):
        resolve_nuclei_templates(allowlist)


def test_invalid_allowlist_shapes_are_rejected(tmp_path: Path) -> None:
    reviewed = tmp_path / "lab-fixture-ok.yaml"
    shutil.copy(TEMPLATES / "lab-fixture-ok.yaml", reviewed)
    good = _entry_for(reviewed)

    # Path traversal in the file name.
    traversal = dict(good, file="../lab-fixture-ok.yaml")
    with pytest.raises(NucleiAllowlistError):
        resolve_nuclei_templates(_write_allowlist(tmp_path, [traversal]))
    # Duplicate ids.
    with pytest.raises(NucleiAllowlistError):
        resolve_nuclei_templates(_write_allowlist(tmp_path, [good, dict(good, file="x.yaml")]))
    # Unknown extra key / bad sha256 / uppercase id.
    for bad in (
        dict(good, extra="nope"),
        dict(good, sha256="not-a-sha"),
        dict(good, id="Upper-Case"),
    ):
        with pytest.raises(NucleiAllowlistError):
            resolve_nuclei_templates(_write_allowlist(tmp_path, [bad]))
    # Empty template list and unknown top-level keys.
    with pytest.raises(NucleiAllowlistError):
        resolve_nuclei_templates(_write_allowlist(tmp_path, []))
    with pytest.raises(NucleiAllowlistError):
        resolve_nuclei_templates(_write_allowlist(tmp_path, [good], extra={"unexpected": 1}))
    # Missing allowlist file.
    with pytest.raises(NucleiAllowlistError):
        resolve_nuclei_templates(tmp_path / "does-not-exist.yaml")
