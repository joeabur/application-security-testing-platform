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
    assert set(config.scanners) == {"semgrep", "trivy"}
    for name, scanner in config.scanners.items():
        assert re.match(r"^[\w./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$", scanner.image), name
        assert scanner.timeout_seconds == 300
    assert config.scanners["semgrep"].rules_file == "python-dangerous.yaml"
    assert config.scanners["trivy"].cache_subdir == "trivy-cache"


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
        "version: 1\nscanners:\n  zap:\n    image: ghcr.io/x/y@sha256:" + "0" * 64 + "\n"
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
    for line in (ROOT / "lab/images.lock").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2:
            name, image = parts
            assert "@sha256:" in image and len(image.rsplit("@sha256:", 1)[1]) == 64, name
        else:
            assert "(built locally" in line, line


def test_allowlist_has_expected_targets() -> None:
    allowlist = load_allowlist(ROOT / "config/allowlist.yaml")
    ids = {entry.id for entry in allowlist.targets}
    assert {"lab-juice-shop", "lab-crapi", "lab-scope-fixture"} <= ids
