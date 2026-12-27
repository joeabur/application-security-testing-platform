"""Helpers for lab tests that probe the running Docker lab stack."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CURL_IMAGE = (
    "curlimages/curl@sha256:463eaf6072688fe96ac64fa623fe73e1dbe25d8ad6c34404a669ad3ce1f104b6"
)
PROXY_URL = "http://egress-proxy:8080"
AUDIT_LOG = ROOT / "data/proxy-audit/proxy-audit.jsonl"


def _docker(*args: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return _docker("info", timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class Lab:
    """Thin wrapper around docker commands used by lab probes."""

    def __init__(self) -> None:
        self.root = ROOT

    def docker(self, *args: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        return _docker(*args, timeout=timeout)

    def curl(self, *args: str, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        """Run curl from a short-lived container attached only to scan-net."""
        return _docker(
            "run",
            "--rm",
            "--network",
            "appsec-scan-net",
            CURL_IMAGE,
            "-sS",
            "-m",
            str(int(timeout)),
            *args,
            timeout=timeout + 30,
        )

    def curl_sh(self, script: str, *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        return _docker(
            "run",
            "--rm",
            "--network",
            "appsec-scan-net",
            "--entrypoint",
            "/bin/sh",
            CURL_IMAGE,
            "-c",
            script,
            timeout=timeout + 30,
        )

    def audit_entries(self) -> list[dict[str, Any]]:
        if not AUDIT_LOG.exists():
            return []
        entries: list[dict[str, Any]] = []
        for line in AUDIT_LOG.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return entries
