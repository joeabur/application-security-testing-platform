"""Pinned scanner config and lab image digest checks."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from appsec_platform.scanners.config import ScannerConfig, load_scanners_config
from appsec_platform.scope.models import load_allowlist

ROOT = Path(__file__).resolve().parents[2]


def test_real_scanners_config_is_pinned() -> None:
    config = load_scanners_config(ROOT / "config/scanners.yaml")
    assert set(config.scanners) == {"semgrep", "trivy", "zap", "nuclei", "bola"}
    for name, scanner in config.scanners.items():
        assert re.match(r"^[\w./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$", scanner.image), name
    assert config.default_scanners == ["semgrep", "trivy"]
    assert config.scanners["semgrep"].rules_file == "python-dangerous.yaml"
    assert config.scanners["semgrep"].timeout_seconds == 300
    assert config.scanners["trivy"].cache_subdir == "trivy-cache"
    assert config.scanners["trivy"].timeout_seconds == 300
    assert config.scanners["zap"].timeout_seconds == 300
    assert config.scanners["zap"].profile == "baseline-passive"
    assert config.scanners["nuclei"].timeout_seconds == 120
    assert config.scanners["nuclei"].profile == "bundled-allowlist"
    assert config.scanners["nuclei"].templates_allowlist == "allowlist.yaml"
    assert config.scanners["bola"].timeout_seconds == 60
    assert config.scanners["bola"].profile == "crapi-bola"


@pytest.mark.parametrize(
    "image",
    [
        "semgrep/semgrep:latest",
        "semgrep/semgrep",
        "semgrep/semgrep@sha256:short",
        "semgrep/semgrep@sha512:" + "0" * 128,
    ],
)
def test_scanner_image_without_digest_is_rejected(image: str) -> None:
    with pytest.raises(ValidationError):
        ScannerConfig(image=image, tool_version="1.0", timeout_seconds=10)


def test_unknown_scanner_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "scanners.yaml"
    path.write_text(
        "version: 1\ndefault_scanners: [semgrep]\nscanners:\n"
        "  semgrep:\n    image: semgrep/semgrep@sha256:" + "0" * 64 + "\n"
        "    tool_version: '1'\n    timeout_seconds: 10\n"
        "  masscan:\n    image: ghcr.io/x/y@sha256:" + "0" * 64 + "\n"
        "    tool_version: '1'\n    timeout_seconds: 10\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_scanners_config(path)


def test_extra_scanner_config_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "scanners.yaml"
    path.write_text(
        "version: 1\ndefault_scanners: [semgrep]\nscanners:\n"
        "  semgrep:\n    image: semgrep/semgrep@sha256:" + "0" * 64 + "\n"
        "    tool_version: '1'\n    timeout_seconds: 10\n    rate_limit: 5\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_scanners_config(path)


@pytest.mark.parametrize(
    "default_scanners",
    ["[]", "[semgrep, semgrep]", "[semgrep, nuclei]"],
)
def test_invalid_default_scanners_are_rejected(tmp_path: Path, default_scanners: str) -> None:
    path = tmp_path / "scanners.yaml"
    path.write_text(
        "version: 1\n"
        f"default_scanners: {default_scanners}\n"
        "scanners:\n"
        "  semgrep:\n    image: semgrep/semgrep@sha256:" + "0" * 64 + "\n"
        "    tool_version: '1'\n    timeout_seconds: 10\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_scanners_config(path)


def test_lab_compose_images_are_pinned_by_digest() -> None:
    compose = (ROOT / "lab/docker-compose.lab.yml").read_text(encoding="utf-8")
    images = re.findall(r"^\s+image:\s*(\S+)\s*$", compose, flags=re.MULTILINE)
    assert images, "no images found in compose file"
    for image in images:
        if image == "appsec-platform:local":
            # Locally built control-plane/proxy image (FROM is checked separately).
            assert "build:" in compose
            continue
        assert re.match(r"^[\w./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$", image), (
            f"unpinned image: {image}"
        )


def test_dockerfile_base_image_is_pinned() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    from_lines = re.findall(r"^FROM\s+(\S+)", dockerfile, flags=re.MULTILINE)
    assert from_lines
    for image in from_lines:
        assert re.match(r"^[\w./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$", image), (
            f"unpinned FROM: {image}"
        )


def test_lab_images_lock_entries_are_pinned() -> None:
    entries: dict[str, str] = {}
    for line in (ROOT / "lab/images.lock").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2:
            name, image = parts
            assert "@sha256:" in image and len(image.rsplit("@sha256:", 1)[1]) == 64, name
            entries[name] = image
        else:
            assert "(built locally" in line, line
    config = load_scanners_config(ROOT / "config/scanners.yaml")
    for tool in ("semgrep", "trivy", "zap", "nuclei"):
        assert entries[tool] == config.scanners[tool].image


def test_allowlist_has_expected_targets() -> None:
    allowlist = load_allowlist(ROOT / "config/allowlist.yaml")
    ids = {entry.id for entry in allowlist.targets}
    assert {"lab-juice-shop", "lab-crapi", "lab-scope-fixture"} <= ids
