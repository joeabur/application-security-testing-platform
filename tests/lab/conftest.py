"""Lab fixtures: skip with NOT_ASSESSED when Docker or the lab stack is missing."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from tests.lab.helpers import Lab, _docker, docker_available


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    if not docker_available():
        pytest.skip("NOT_ASSESSED: Docker is not available for lab tests")
    required = {
        "appsec-egress-proxy": "healthy",
        "appsec-scope-fixture": "healthy",
        "lab-juice-shop": None,
    }
    missing: list[str] = []
    for container, wanted_health in required.items():
        probe = _docker(
            "inspect",
            "--format",
            "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            container,
        )
        if probe.returncode != 0:
            missing.append(f"{container} (missing)")
            continue
        status, health = probe.stdout.strip().split("|", 1)
        if status != "running":
            missing.append(f"{container} ({status})")
        elif wanted_health is not None and health != wanted_health:
            missing.append(f"{container} (health={health})")
    networks = _docker(
        "network",
        "inspect",
        "--format",
        "{{.Name}}",
        "appsec-scan-net",
        "appsec-lab-net",
    )
    if networks.returncode != 0:
        missing.append("lab networks appsec-scan-net/appsec-lab-net")
    if missing:
        pytest.skip(
            "NOT_ASSESSED: lab stack is not running ("
            + ", ".join(missing)
            + "); run scripts/lab_up.sh"
        )
    yield Lab()
