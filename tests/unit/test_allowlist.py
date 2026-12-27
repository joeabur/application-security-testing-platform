from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from appsec_platform.scope.models import Allowlist, AllowlistEntry, load_allowlist


def entry(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "lab-juice-shop",
        "scheme": "http",
        "host": "juice-shop",
        "port": 3000,
        "allowed_path_prefixes": ["/"],
        "allowed_methods": ["GET", "HEAD"],
        "rate_limit": {"requests_per_second": 5, "burst": 10},
        "lab_cidrs": ["172.30.0.0/24"],
    }
    base.update(overrides)
    return base


def test_repo_allowlist_is_valid() -> None:
    allowlist = load_allowlist(Path(__file__).resolve().parents[2] / "config" / "allowlist.yaml")
    assert allowlist.find("http", "juice-shop", 3000) is not None
    assert allowlist.find("http", "crapi-web", 80) is not None


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"lab_cidrs": ["127.0.0.0/8"]}, "private, non-loopback"),
        ({"lab_cidrs": ["169.254.0.0/16"]}, "private, non-loopback"),
        ({"lab_cidrs": ["0.0.0.0/0"]}, "private, non-loopback"),
        ({"scheme": "https", "port": 443, "host_level_only": False}, "host_level_only"),
        ({"host_level_only": True}, "host_level_only"),
        ({"allowed_path_prefixes": []}, "allowed_path_prefixes"),
        ({"allowed_methods": []}, "allowed_methods"),
        ({"id": "Bad_ID"}, "String should match pattern"),
        ({"host": "127.0.0.1"}, "IP literal"),
        ({"unknown_field": 1}, "Extra inputs are not permitted"),
    ],
)
def test_invalid_entries_rejected(overrides: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError) as excinfo:
        AllowlistEntry.model_validate(entry(**overrides))
    assert message in str(excinfo.value)


def test_duplicate_ids_rejected() -> None:
    with pytest.raises(ValidationError):
        Allowlist.model_validate({"targets": [entry(), entry()]})


def test_https_entry_requires_host_level() -> None:
    parsed = AllowlistEntry.model_validate(
        entry(
            id="secure",
            scheme="https",
            port=443,
            host="secure.test",
            allowed_path_prefixes=[],
            allowed_methods=[],
            host_level_only=True,
        )
    )
    assert parsed.host_level_only is True
    with pytest.raises(ValidationError):
        AllowlistEntry.model_validate(
            entry(id="secure", scheme="https", port=443, host="secure.test")
        )


def test_example_prefixes_normalized() -> None:
    parsed = AllowlistEntry.model_validate(entry(allowed_path_prefixes=["/rest/"]))
    assert parsed.allowed_path_prefixes == ["/rest/"]
