"""Audit event JSON schema tests: passing and failing fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "docs/schemas/audit_event.schema.json").read_text(encoding="utf-8"))
FIXTURES = ROOT / "tests/fixtures/audit"
VALIDATOR = Draft202012Validator(SCHEMA)

VALID = ["valid_allow.json", "valid_minimal.json"]
INVALID = [
    "invalid_missing_entry_hash.json",
    "invalid_short_prev_hash.json",
    "invalid_negative_seq.json",
    "invalid_extra_field.json",
    "invalid_timestamp.json",
    "invalid_empty_actor.json",
    "invalid_details_type.json",
    "invalid_request_hash.json",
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
    assert list(VALIDATOR.iter_errors(doc)), f"{name} unexpectedly validated"


def test_every_fixture_is_covered() -> None:
    on_disk = {path.name for path in FIXTURES.glob("*.json")}
    assert on_disk == set(VALID) | set(INVALID)
