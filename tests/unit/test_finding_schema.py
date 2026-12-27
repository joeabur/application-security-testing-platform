"""Finding JSON schema tests: passing and failing fixtures (docs/schemas/finding.schema.json)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "docs/schemas/finding.schema.json").read_text(encoding="utf-8"))
FIXTURES = ROOT / "tests/fixtures/findings"
VALIDATOR = Draft202012Validator(SCHEMA)

VALID = ["valid_file.json", "valid_dependency.json"]
INVALID = [
    "invalid_missing_title.json",
    "invalid_severity.json",
    "invalid_uuid_version.json",
    "invalid_fingerprint.json",
    "invalid_cwe_type.json",
    "invalid_reference_scheme.json",
    "invalid_file_location.json",
    "invalid_extra_target_field.json",
    "invalid_no_sources.json",
    "invalid_created_at.json",
    "invalid_environment.json",
    "invalid_dependency_missing_package.json",
]


def test_schema_itself_is_valid() -> None:
    Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.parametrize("name", VALID)
def test_valid_fixture_passes_schema(name: str) -> None:
    doc = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert list(VALIDATOR.iter_errors(doc)) == []


@pytest.mark.parametrize("name", INVALID)
def test_invalid_fixture_fails_schema(name: str) -> None:
    doc = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    errors = list(VALIDATOR.iter_errors(doc))
    assert errors, f"{name} unexpectedly validated"


def test_every_fixture_is_covered() -> None:
    on_disk = {path.name for path in FIXTURES.glob("*.json")}
    assert on_disk == set(VALID) | set(INVALID)
