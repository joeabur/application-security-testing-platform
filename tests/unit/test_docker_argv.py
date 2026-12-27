"""Fixed argv builders for scanner containers: hardening flags, mounts, no user input."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from appsec_platform.core.config import Settings
from appsec_platform.jobs.docker import (
    CPU_LIMIT,
    MEMORY_LIMIT,
    PIDS_LIMIT,
    build_force_remove_command,
    build_semgrep_command,
    build_trivy_command,
    container_name,
    docker_base_argv,
)
from appsec_platform.scanners.config import ScannerConfig, load_scanners_config

ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "01900000-0000-7000-8000-0000000000cc"


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        rules_dir=ROOT / "rules/semgrep",
        scan_network="appsec-scan-net",
        proxy_url="http://egress-proxy:8080",
    )


def _config(name: Literal["semgrep", "trivy"]) -> ScannerConfig:
    return load_scanners_config(ROOT / "config/scanners.yaml").scanners[name]


def _pair(argv: list[str], flag: str) -> tuple[str, str]:
    index = argv.index(flag)
    return argv[index], argv[index + 1]


def _mount_value(argv: list[str], container_path: str) -> str:
    for index, arg in enumerate(argv):
        if arg == "-v":
            value = argv[index + 1]
            if value.endswith(f":{container_path}:ro") or value.endswith(f":{container_path}:rw"):
                return value
    raise AssertionError(f"no mount for {container_path}")


def test_semgrep_command_is_hardened_and_uses_fixed_flags(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    config = _config("semgrep")
    source = tmp_path / "data/uploads/job/src"
    output = tmp_path / "data/runs/run"
    source.mkdir(parents=True)
    output.mkdir(parents=True)
    argv = build_semgrep_command(
        settings, config, run_id=RUN_ID, source_dir=source, output_dir=output
    )

    assert argv[:2] == ["docker", "run"]
    assert "--rm" in argv
    assert _pair(argv, "--name") == ("--name", container_name(RUN_ID))
    assert _pair(argv, "--network") == ("--network", "appsec-scan-net")
    assert _pair(argv, "--cap-drop") == ("--cap-drop", "ALL")
    assert _pair(argv, "--security-opt") == ("--security-opt", "no-new-privileges")
    assert "--read-only" in argv
    assert _pair(argv, "--pids-limit") == ("--pids-limit", PIDS_LIMIT)
    assert _pair(argv, "--memory") == ("--memory", MEMORY_LIMIT)
    assert _pair(argv, "--cpus") == ("--cpus", CPU_LIMIT)
    assert _pair(argv, "--user") == ("--user", f"{os.getuid()}:{os.getgid()}")
    assert "--privileged" not in argv
    assert not any("docker.sock" in arg for arg in argv)
    assert "NO_PROXY=" in argv
    assert "HTTP_PROXY=http://egress-proxy:8080" in argv
    assert "HTTPS_PROXY=http://egress-proxy:8080" in argv
    assert "SEMGREP_SEND_METRICS=off" in argv

    assert _mount_value(argv, "/src").endswith("/src:ro")
    assert _mount_value(argv, "/rules.yaml").endswith("/rules.yaml:ro")
    assert _mount_value(argv, "/out").endswith("/out:rw")

    image_index = argv.index(config.image)
    assert argv[image_index - 2 : image_index] == ["--entrypoint", "semgrep"]
    assert argv[image_index + 1 :] == [
        "scan",
        "--config",
        "/rules.yaml",
        "--json",
        "--output",
        "/out/semgrep.json",
        "--error",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "/src",
    ]


def test_trivy_command_is_hardened_and_offline(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    config = _config("trivy")
    source = tmp_path / "data/uploads/job/src"
    output = tmp_path / "data/runs/run"
    cache = tmp_path / "data/trivy-cache"
    for path in (source, output, cache):
        path.mkdir(parents=True)
    argv = build_trivy_command(
        settings, config, run_id=RUN_ID, source_dir=source, output_dir=output, cache_dir=cache
    )
    image_index = argv.index(config.image)
    assert argv[image_index + 1 :] == [
        "fs",
        "--format",
        "json",
        "--scanners",
        "vuln",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--cache-dir",
        "/cache",
        "--quiet",
        "--output",
        "/out/trivy.json",
        "/src",
    ]
    assert _pair(argv, "--cap-drop") == ("--cap-drop", "ALL")
    assert _pair(argv, "--security-opt") == ("--security-opt", "no-new-privileges")
    assert "--read-only" in argv
    assert "--privileged" not in argv
    assert not any("docker.sock" in arg for arg in argv)
    assert _mount_value(argv, "/cache").endswith("/cache:ro")
    assert _mount_value(argv, "/src").endswith("/src:ro")
    assert _mount_value(argv, "/out").endswith("/out:rw")


def test_semgrep_requires_rules_file(tmp_path: Path) -> None:
    config = _config("semgrep").model_copy(update={"rules_file": None})
    try:
        build_semgrep_command(
            _settings(tmp_path),
            config,
            run_id=RUN_ID,
            source_dir=tmp_path,
            output_dir=tmp_path,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError when rules_file is missing")


def test_force_remove_command(tmp_path: Path) -> None:
    argv = build_force_remove_command(_settings(tmp_path), RUN_ID)
    assert argv == ["docker", "rm", "--force", f"appsec-scan-{RUN_ID}"]


def test_base_argv_puts_extra_env_before_image_and_omits_absent_entrypoint(
    tmp_path: Path,
) -> None:
    image = _config("trivy").image
    argv = docker_base_argv(
        _settings(tmp_path),
        image=image,
        run_id=RUN_ID,
        mounts=[],
        env={"FOO": "bar"},
    )
    assert "FOO=bar" in argv
    assert argv[-1] == image
    assert "--entrypoint" not in argv
