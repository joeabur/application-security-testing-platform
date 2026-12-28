"""OWASP Top 10:2025 and API Security Top 10:2023 mapping tests (docs/PLAN.md §8.4)."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_platform.findings.owasp import OwaspMap, load_owasp_map

ROOT = Path(__file__).resolve().parents[2]
REAL_MAP = ROOT / "policy/owasp_map.yaml"
FIXTURES = ROOT / "tests/fixtures/owasp"

TOP10_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
API_TOP10_2023 = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
}


@pytest.fixture(scope="module")
def real_map() -> OwaspMap:
    return load_owasp_map(REAL_MAP)


def test_policy_map_contains_both_official_framework_lists(real_map: OwaspMap) -> None:
    assert dict(real_map.frameworks["owasp-top10-2025"]) == TOP10_2025
    assert dict(real_map.frameworks["owasp-api-top10-2023"]) == API_TOP10_2023
    assert set(real_map.frameworks) == {"owasp-top10-2025", "owasp-api-top10-2023"}


def test_mapped_fixtures_for_owasp_top10_2025(real_map: OwaspMap) -> None:
    # Rule-key mappings for Semgrep and ZAP rules.
    assert real_map.lookup(["semgrep:python-subprocess-shell-true"], []) == [
        {"framework": "owasp-top10-2025", "id": "A05", "name": "Injection"}
    ]
    assert real_map.lookup(["zap:10038"], []) == [
        {"framework": "owasp-top10-2025", "id": "A02", "name": "Security Misconfiguration"}
    ]
    assert real_map.lookup(["zap:10098"], []) == [
        {"framework": "owasp-top10-2025", "id": "A02", "name": "Security Misconfiguration"}
    ]
    # CWE fallback for tool-specific CVE rule ids (Trivy).
    assert real_map.lookup(["trivy:CVE-2019-14234"], [89]) == [
        {"framework": "owasp-top10-2025", "id": "A05", "name": "Injection"}
    ]
    assert real_map.lookup(["trivy:CVE-2019-18074"], [522]) == [
        {"framework": "owasp-top10-2025", "id": "A04", "name": "Cryptographic Failures"}
    ]
    assert real_map.lookup(["trivy:CVE-2021-28658"], [22]) == [
        {"framework": "owasp-top10-2025", "id": "A01", "name": "Broken Access Control"}
    ]


def test_mapped_fixtures_for_owasp_api_top10_2023(real_map: OwaspMap) -> None:
    assert real_map.lookup(["bola:crapi-object-read"], [639]) == [
        {
            "framework": "owasp-api-top10-2023",
            "id": "API1",
            "name": "Broken Object Level Authorization",
        }
    ]


def test_rule_key_is_checked_before_cwe(real_map: OwaspMap) -> None:
    # The BOLA rule maps to API1; a conflicting CWE mapping must not replace it.
    result = real_map.lookup(["bola:crapi-object-read"], [78])
    assert [(item["framework"], item["id"]) for item in result] == [
        ("owasp-api-top10-2023", "API1")
    ]


def test_unmapped_fixture_stays_unmapped(real_map: OwaspMap) -> None:
    assert real_map.lookup(["nuclei:lab-fixture-ok"], []) == []
    assert real_map.lookup(["zap:10109"], []) == []
    assert real_map.lookup(["unknown:rule"], [99999]) == []


def test_lookup_deduplicates_and_sorts_matches(real_map: OwaspMap) -> None:
    result = real_map.lookup(["unknown:rule"], [89, 79, 89])
    assert [(item["framework"], item["id"]) for item in result] == [("owasp-top10-2025", "A05")]


def test_valid_minimal_fixture_loads() -> None:
    loaded = load_owasp_map(FIXTURES / "valid_minimal.yaml")
    assert list(loaded.frameworks) == ["owasp-top10-2025", "owasp-api-top10-2023"]
    assert loaded.lookup(["semgrep:python-eval-untrusted"], [89]) == [
        {"framework": "owasp-top10-2025", "id": "A05", "name": "Injection"}
    ]
    assert loaded.lookup(["bola:crapi-object-read"], []) == [
        {
            "framework": "owasp-api-top10-2023",
            "id": "API1",
            "name": "Broken Object Level Authorization",
        }
    ]


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("invalid_unknown_category.yaml", "unknown category"),
        ("invalid_unknown_framework.yaml", "unknown framework"),
        ("invalid_extra_key.yaml", "unknown OWASP map config keys"),
        ("invalid_duplicate_entry.yaml", "duplicate entry"),
        ("invalid_bad_version.yaml", "version must be 1"),
        ("invalid_missing_frameworks.yaml", "frameworks must be a non-empty mapping"),
        ("invalid_cwe_not_int.yaml", "CWE keys must be positive integers"),
        ("invalid_entry_extra_key.yaml", "exactly framework and id"),
    ],
)
def test_invalid_fixture_is_rejected(name: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        load_owasp_map(FIXTURES / name)


def test_missing_map_file_fails_loudly(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_owasp_map(tmp_path / "missing.yaml")
