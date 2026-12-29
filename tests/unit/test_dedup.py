"""Fingerprint dedup, merge rules and cross-tool alias tests (docs/PLAN.md §8.3)."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from appsec_platform.findings.aliases import RuleAliases, load_rule_aliases
from appsec_platform.findings.dedup import dedupe_findings, location_key_for
from appsec_platform.findings.owasp import load_owasp_map
from appsec_platform.findings.schema import TargetRef, build_finding, fingerprint_for

ROOT = Path(__file__).resolve().parents[2]
ALIAS_FIXTURE = ROOT / "tests/fixtures/dedup/aliases.yaml"
DUPLICATE_FIXTURE = ROOT / "tests/fixtures/dedup/duplicate_findings.json"
OWASP_MAP = load_owasp_map(ROOT / "policy/owasp_map.yaml")
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
TARGET = TargetRef("lab-juice-shop", "http", "juice-shop", 3000)


def _aliases() -> RuleAliases:
    return load_rule_aliases(ALIAS_FIXTURE)


def _duplicates() -> list[dict[str, Any]]:
    loaded = json.loads(DUPLICATE_FIXTURE.read_text(encoding="utf-8"))
    assert isinstance(loaded, list)
    return loaded


def _endpoint_finding(
    *,
    finding_id: str,
    tool: str,
    rule_id: str,
    rule_key: str,
    target_id: str = "lab-juice-shop",
    url: str = "http://juice-shop:3000/search?q=1",
    method: str = "GET",
    parameter: str | None = "q",
    severity: str = "medium",
    confidence: str = "high",
    cwe: list[int] | None = None,
    evidence: dict[str, str] | None = None,
    references: list[str] | None = None,
    remediation: str | None = "Fix it.",
    title: str = "Finding",
    description: str = "Description",
) -> dict[str, Any]:
    location: dict[str, Any] = {"kind": "endpoint", "url": url, "method": method}
    if parameter is not None:
        location["parameter"] = parameter
    from urllib.parse import urlsplit

    path = urlsplit(url).path or "/"
    return build_finding(
        finding_id=finding_id,
        fingerprint=fingerprint_for(
            rule_key=rule_key,
            target_id=target_id,
            location_key=f"{method} {path}",
            parameter=parameter,
        ),
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        cwe=cwe or [],
        owasp=[],
        cvss=None,
        target=TargetRef(target_id, "http", "juice-shop", 3000),
        location=location,
        evidence=evidence or {},
        remediation=remediation,
        references=references or [],
        sources=[
            {
                "tool": tool,
                "tool_version": "1.0.0",
                "rule_id": rule_id,
                "scan_run_id": "01900000-0000-7000-8000-0000000000f1",
            }
        ],
    )


# ------------------------------------------------------------------ aliases


def test_alias_config_maps_qualified_rules_and_orders_priority() -> None:
    aliases = _aliases()
    assert aliases.canonical_rule_key("zap", "cross-site-scripting") == "web:reflected-xss"
    assert aliases.canonical_rule_key("nuclei", "xss-reflected") == "web:reflected-xss"
    assert aliases.is_aliased("zap", "cross-site-scripting") is True
    # Unknown tool/rule keeps its tool-qualified key and is never aliased.
    assert aliases.canonical_rule_key("semgrep", "unknown-rule") == "semgrep:unknown-rule"
    assert aliases.is_aliased("semgrep", "unknown-rule") is False
    assert aliases.priority_for("zap") < aliases.priority_for("nuclei")
    assert aliases.priority_for("unlisted-tool") == len(aliases.source_priority)


def test_real_policy_aliases_load() -> None:
    aliases = load_rule_aliases(ROOT / "policy/rule_aliases.yaml")
    assert aliases.source_priority == ("semgrep", "trivy", "zap", "nuclei", "bola")
    assert aliases.canonical_rule_key("zap", "10038") == "zap:10038"


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("invalid_bad_version.yaml", "version must be 1"),
        ("invalid_self_alias.yaml", "maps to itself"),
        ("invalid_duplicate_priority.yaml", "must be unique"),
    ],
)
def test_invalid_alias_config_is_rejected(name: str, message: str) -> None:
    path = ROOT / "tests/fixtures/dedup" / name
    with pytest.raises(ValueError, match=message):
        load_rule_aliases(path)


def test_missing_alias_config_fails_loudly(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_rule_aliases(tmp_path / "missing.yaml")


# ----------------------------------------------------------- dedup + merge


def test_same_rule_from_two_tools_merges_into_one_finding_with_two_sources() -> None:
    merged = dedupe_findings(_duplicates(), aliases=_aliases(), owasp_map=OWASP_MAP)
    assert len(merged) == 1
    finding = merged[0]
    assert list(VALIDATOR.iter_errors(finding)) == []

    # Unified fingerprint is computed from the canonical aliased rule key,
    # normalised location (trailing slash/query dropped) and parameter.
    assert finding["fingerprint"] == fingerprint_for(
        rule_key="web:reflected-xss",
        target_id="lab-juice-shop",
        location_key="GET /search",
        parameter="q",
    )
    assert finding["fingerprint"] not in {row["fingerprint"] for row in _duplicates()}

    # zap has higher configured priority than nuclei, so it is the primary.
    assert finding["id"] == "01900000-0000-7000-8000-0000000000b1"
    assert finding["title"] == "Cross-site scripting"
    assert finding["location"]["url"] == "http://juice-shop:3000/search?q=1"
    assert [(s["tool"], s["rule_id"]) for s in finding["sources"]] == [
        ("zap", "cross-site-scripting"),
        ("nuclei", "xss-reflected"),
    ]
    assert {s["finding_id"] for s in finding["sources"]} == {"01900000-0000-7000-8000-0000000000b1"}

    # Union of severity/confidence/CWEs/references/evidence, max severity.
    assert finding["severity"] == "high"
    assert finding["confidence"] == "high"
    assert finding["cwe"] == [79, 80]
    assert finding["references"] == [
        "https://www.zaproxy.org/docs/alerts/40012/",
        "https://owasp.org/www-community/attacks/xss/",
    ]
    # Conflicting redacted evidence from both sources is unioned, not just the
    # notes: request evidence differs here (trailing slash on nuclei's copy).
    assert finding["evidence"]["request_redacted"] == (
        "GET /search?q=1 HTTP/1.1\nHost: juice-shop:3000\nAuthorization: [REDACTED]\n"
        "\n---\n"
        "GET /search/?q=1 HTTP/1.1\nHost: juice-shop:3000\n"
    )
    assert finding["evidence"]["response_redacted"] == "HTTP/1.1 200 OK\n\n<b>q=1</b>"
    assert finding["evidence"]["notes"] == "zap note\n---\nnuclei note"
    assert finding["owasp"] == [{"framework": "owasp-top10-2025", "id": "A05", "name": "Injection"}]


def test_conflicting_same_key_evidence_is_unioned_and_identical_values_deduped() -> None:
    def row(finding_id: str, tool: str, evidence: dict[str, str]) -> dict[str, Any]:
        return _endpoint_finding(
            finding_id=finding_id,
            tool=tool,
            rule_id="cross-site-scripting" if tool == "zap" else "xss-reflected",
            rule_key="web:reflected-xss",
            evidence=evidence,
        )

    first = row(
        "01900000-0000-7000-8000-000000000201",
        "zap",
        {
            "request_redacted": "GET /search?q=1 HTTP/1.1\n\n",
            "response_redacted": "HTTP/1.1 200 OK\n\nfirst response",
            "notes": "zap note",
        },
    )
    second = row(
        "01900000-0000-7000-8000-000000000202",
        "nuclei",
        {
            "request_redacted": "GET /search?q=2 HTTP/1.1\n\n",
            "response_redacted": "HTTP/1.1 200 OK\n\nsecond response",
            "notes": "zap note",
        },
    )
    merged = dedupe_findings([second, first], aliases=_aliases(), owasp_map=OWASP_MAP)
    assert len(merged) == 1
    evidence = merged[0]["evidence"]
    assert evidence["request_redacted"] == (
        "GET /search?q=1 HTTP/1.1\n\n\n---\nGET /search?q=2 HTTP/1.1\n\n"
    )
    assert evidence["response_redacted"] == (
        "HTTP/1.1 200 OK\n\nfirst response\n---\nHTTP/1.1 200 OK\n\nsecond response"
    )
    # Identical note values are kept once.
    assert evidence["notes"] == "zap note"


def test_merge_is_deterministic_regardless_of_input_order() -> None:
    rows = _duplicates()
    forward = dedupe_findings(rows, aliases=_aliases(), owasp_map=OWASP_MAP)
    backward = dedupe_findings(list(reversed(rows)), aliases=_aliases(), owasp_map=OWASP_MAP)
    assert forward == backward


def test_primary_follows_configured_source_priority() -> None:
    aliases = replace(_aliases(), source_priority=("nuclei", "zap"))
    merged = dedupe_findings(_duplicates(), aliases=aliases, owasp_map=OWASP_MAP)
    assert len(merged) == 1
    assert merged[0]["id"] == "01900000-0000-7000-8000-0000000000b2"
    assert merged[0]["title"] == "Reflected XSS via q"
    assert [s["tool"] for s in merged[0]["sources"]] == ["nuclei", "zap"]


def test_same_tool_tie_break_uses_rule_scan_run_and_finding_id() -> None:
    first = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-0000000000c1",
        tool="zap",
        rule_id="10038",
        rule_key="zap:10038",
        severity="low",
        evidence={"notes": "first"},
    )
    second = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-0000000000c2",
        tool="zap",
        rule_id="10038",
        rule_key="zap:10038",
        severity="medium",
        evidence={"notes": "second"},
    )
    merged = dedupe_findings([second, first], aliases=_aliases(), owasp_map=OWASP_MAP)
    assert len(merged) == 1
    # Same priority/tool/rule/run: lower finding id wins deterministically.
    assert merged[0]["id"] == "01900000-0000-7000-8000-0000000000c1"
    assert merged[0]["severity"] == "medium"
    assert merged[0]["evidence"]["notes"] == "first\n---\nsecond"


def test_different_target_or_parameter_stays_distinct() -> None:
    base = _duplicates()
    different_target = copy.deepcopy(base[0])
    different_target["id"] = "01900000-0000-7000-8000-0000000000d1"
    different_target["target"]["target_id"] = "lab-crapi"
    different_target["sources"][0]["finding_id"] = different_target["id"]

    different_param = copy.deepcopy(base[0])
    different_param["id"] = "01900000-0000-7000-8000-0000000000d2"
    different_param["location"]["parameter"] = "redirect"
    different_param["sources"][0]["finding_id"] = different_param["id"]

    merged = dedupe_findings(
        [base[0], different_target, different_param], aliases=_aliases(), owasp_map=OWASP_MAP
    )
    assert len(merged) == 3
    assert len({row["fingerprint"] for row in merged}) == 3
    for row in merged:
        assert list(VALIDATOR.iter_errors(row)) == []


def test_different_path_on_same_target_stays_distinct() -> None:
    first = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-0000000000e1",
        tool="zap",
        rule_id="cross-site-scripting",
        rule_key="web:reflected-xss",
        url="http://juice-shop:3000/search?q=1",
    )
    second = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-0000000000e2",
        tool="nuclei",
        rule_id="xss-reflected",
        rule_key="web:reflected-xss",
        url="http://juice-shop:3000/feedback?q=1",
    )
    merged = dedupe_findings([first, second], aliases=_aliases(), owasp_map=OWASP_MAP)
    assert len(merged) == 2


def test_unaliased_rules_from_different_tools_are_not_merged() -> None:
    rows = [
        _endpoint_finding(
            finding_id="01900000-0000-7000-8000-0000000000f1",
            tool="zap",
            rule_id="same-rule-id",
            rule_key="zap:same-rule-id",
        ),
        _endpoint_finding(
            finding_id="01900000-0000-7000-8000-0000000000f2",
            tool="nuclei",
            rule_id="same-rule-id",
            rule_key="nuclei:same-rule-id",
        ),
    ]
    # Raw stored fingerprints differ because each tool-qualified key is hashed.
    merged = dedupe_findings(rows, aliases=_aliases(), owasp_map=OWASP_MAP)
    assert len(merged) == 2
    assert {row["sources"][0]["tool"] for row in merged} == {"zap", "nuclei"}


def test_unaliased_same_fingerprint_is_deduplicated() -> None:
    first = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-0000000000c1",
        tool="zap",
        rule_id="10038",
        rule_key="zap:10038",
    )
    second = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-0000000000c2",
        tool="zap",
        rule_id="10038",
        rule_key="zap:10038",
    )
    assert first["fingerprint"] == second["fingerprint"]
    merged = dedupe_findings([second, first], aliases=_aliases(), owasp_map=OWASP_MAP)
    assert len(merged) == 1
    assert len(merged[0]["sources"]) == 1
    assert merged[0]["id"] == first["id"]


def test_rule_mapping_takes_precedence_over_cwe_mapping() -> None:
    finding = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-000000000101",
        tool="bola",
        rule_id="crapi-object-read",
        rule_key="bola:crapi-object-read",
        cwe=[639],
    )
    merged = dedupe_findings([finding], aliases=_aliases(), owasp_map=OWASP_MAP)
    assert merged[0]["owasp"] == [
        {
            "framework": "owasp-api-top10-2023",
            "id": "API1",
            "name": "Broken Object Level Authorization",
        }
    ]


def test_unmapped_and_cwe_mapped_findings() -> None:
    unmapped = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-000000000102",
        tool="nuclei",
        rule_id="lab-fixture-ok",
        rule_key="nuclei:lab-fixture-ok",
        cwe=[],
        url="http://juice-shop:3000/ok",
        parameter=None,
    )
    mapped_rule = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-000000000103",
        tool="semgrep",
        rule_id="python-subprocess-shell-true",
        rule_key="semgrep:python-subprocess-shell-true",
        cwe=[78],
    )
    mapped_cwe = _endpoint_finding(
        finding_id="01900000-0000-7000-8000-000000000104",
        tool="trivy",
        rule_id="CVE-2021-33571",
        rule_key="trivy:CVE-2021-33571",
        cwe=[918],
    )
    merged = dedupe_findings(
        [unmapped, mapped_rule, mapped_cwe], aliases=_aliases(), owasp_map=OWASP_MAP
    )
    by_id = {row["id"]: row for row in merged}
    assert by_id[unmapped["id"]]["owasp"] == []
    assert [
        (item["framework"], item["id"], item["name"]) for item in by_id[mapped_rule["id"]]["owasp"]
    ] == [("owasp-top10-2025", "A05", "Injection")]
    assert [
        (item["framework"], item["id"], item["name"]) for item in by_id[mapped_cwe["id"]]["owasp"]
    ] == [("owasp-top10-2025", "A01", "Broken Access Control")]


def test_merged_evidence_is_capped() -> None:
    row = _duplicates()[0]
    row["evidence"]["notes"] = "N" * 5000
    merged = dedupe_findings([row], aliases=_aliases(), owasp_map=OWASP_MAP)
    notes = merged[0]["evidence"]["notes"]
    assert len(notes.encode("utf-8")) <= 4096
    assert notes.endswith("…[truncated]")


def test_custom_cap_function_is_applied_to_merged_evidence() -> None:
    rows = _duplicates()
    merged = dedupe_findings(
        rows,
        aliases=_aliases(),
        owasp_map=OWASP_MAP,
        cap_text=lambda text: text[:12] + "…",
    )
    assert len(merged[0]["evidence"]["notes"]) <= 25
    assert merged[0]["evidence"]["notes"].endswith("…")


def test_finding_without_sources_is_rejected() -> None:
    row = _duplicates()[0]
    row["sources"] = []
    with pytest.raises(ValueError, match="at least one source"):
        dedupe_findings([row], aliases=_aliases(), owasp_map=OWASP_MAP)


# ----------------------------------------------------------- location keys


def test_location_key_normalisation() -> None:
    assert (
        location_key_for(
            {"kind": "endpoint", "method": "get", "url": "http://juice-shop:3000/search/?q=1"}
        )
        == "GET /search"
    )
    assert location_key_for(
        {"kind": "endpoint", "url": "http://juice-shop:3000", "method": "GET"}
    ) == ("GET /")
    assert location_key_for({"kind": "url", "url": "http://juice-shop:3000/a/b/?x=1"}) == "/a/b"
    assert location_key_for({"kind": "file", "file_path": "app.py", "line": 4}) == "app.py:4"
    assert (
        location_key_for(
            {
                "kind": "dependency",
                "file_path": "requirements.txt",
                "package": {"ecosystem": "pip", "name": "django", "version": "2.2.0"},
            }
        )
        == "requirements.txt:django@2.2.0"
    )


def test_findings_schema_validates_real_duplicate_fixture_after_dedup() -> None:
    for row in _duplicates():
        assert list(VALIDATOR.iter_errors(row)) == []
