"""Fixed argv builders for scanner containers: hardening flags, mounts, no user input."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import pytest

from appsec_platform.core.config import Settings
from appsec_platform.jobs.docker import (
    CPU_LIMIT,
    MEMORY_LIMIT,
    PIDS_LIMIT,
    ZAP_TMPFS_OPTIONS,
    build_bola_command,
    build_force_remove_command,
    build_nuclei_command,
    build_semgrep_command,
    build_trivy_command,
    build_zap_command,
    container_name,
    docker_base_argv,
)
from appsec_platform.scanners.config import ScannerConfig, load_scanners_config
from appsec_platform.scanners.nuclei import AllowedNucleiTemplate

ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "01900000-0000-7000-8000-0000000000cc"


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        rules_dir=ROOT / "rules/semgrep",
        scan_network="appsec-scan-net",
        proxy_url="http://egress-proxy:8080",
    )


def _config(name: Literal["semgrep", "trivy", "zap", "nuclei", "bola"]) -> ScannerConfig:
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


@pytest.mark.parametrize(("uid", "gid"), [(0, 0), (0, 1000), (1000, 0)])
def test_root_worker_uid_or_gid_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uid: int, gid: int
) -> None:
    monkeypatch.setattr(os, "getuid", lambda: uid)
    monkeypatch.setattr(os, "getgid", lambda: gid)
    with pytest.raises(ValueError, match="non-root"):
        docker_base_argv(
            _settings(tmp_path),
            image=_config("semgrep").image,
            run_id=RUN_ID,
            mounts=[],
        )


def test_non_root_worker_uid_is_passed_to_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "getuid", lambda: 1234)
    monkeypatch.setattr(os, "getgid", lambda: 5678)
    argv = docker_base_argv(
        _settings(tmp_path), image=_config("semgrep").image, run_id=RUN_ID, mounts=[]
    )
    assert _pair(argv, "--user") == ("--user", "1234:5678")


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


def _assert_common_hardening(argv: list[str], image: str) -> None:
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
    image_index = argv.index(image)
    assert argv[image_index - 2 : image_index] == ["--entrypoint", argv[image_index - 1]]
    assert len(argv) > image_index + 1


def test_zap_baseline_command_is_passive_and_proxied(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    config = _config("zap")
    output = tmp_path / "data/runs/run"
    output.mkdir(parents=True)
    argv = build_zap_command(
        settings,
        config,
        run_id=RUN_ID,
        target_url="http://juice-shop:3000/",
        output_dir=output,
    )
    _assert_common_hardening(argv, config.image)
    assert _pair(argv, "--entrypoint") == ("--entrypoint", "zap-baseline.py")
    assert _pair(argv, "--tmpfs") == ("--tmpfs", ZAP_TMPFS_OPTIONS)
    assert "size=256m" in ZAP_TMPFS_OPTIONS
    assert _mount_value(argv, "/zap/wrk") == f"{(output / 'out').resolve()}:/zap/wrk:rw"
    image_index = argv.index(config.image)
    assert argv[image_index + 1 :] == [
        "-t",
        "http://juice-shop:3000/",
        "-J",
        "zap.json",
        "-m",
        "1",
        "-T",
        "3",
        "-z",
        "-dir /tmp/zap-home -silent -config connection.proxyChain.enabled=true "
        "-config connection.proxyChain.hostName=egress-proxy "
        "-config connection.proxyChain.port=8080",
    ]
    # Baseline only: no active-scan flags are ever passed.
    assert "-a" not in argv
    assert not any("active" in arg.lower() for arg in argv)


def test_zap_command_rejects_unusable_proxy_urls(tmp_path: Path) -> None:
    config = _config("zap")
    for proxy_url in (
        "https://egress-proxy:8080",
        "http://egress-proxy",
        "http://egress-proxy:notaport",
        "http://bad host:8080",
    ):
        settings = _settings(tmp_path).model_copy(update={"proxy_url": proxy_url})
        try:
            build_zap_command(
                settings,
                config,
                run_id=RUN_ID,
                target_url="http://juice-shop:3000/",
                output_dir=tmp_path,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for proxy_url={proxy_url!r}")


def test_nuclei_command_mounts_only_reviewed_templates(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    config = _config("nuclei")
    output = tmp_path / "data/runs/run"
    output.mkdir(parents=True)
    template_path = (ROOT / "rules/nuclei/lab-fixture-ok.yaml").resolve()
    templates = [AllowedNucleiTemplate(id="lab-fixture-ok", path=template_path, sha256="0" * 64)]
    argv = build_nuclei_command(
        settings,
        config,
        run_id=RUN_ID,
        target_url="http://test-target:8000/ok",
        output_dir=output,
        templates=templates,
    )
    _assert_common_hardening(argv, config.image)
    assert _pair(argv, "--entrypoint") == ("--entrypoint", "nuclei")
    assert _pair(argv, "--tmpfs") == ("--tmpfs", "/tmp:rw,noexec,nosuid,size=64m")
    assert _mount_value(argv, "/templates/lab-fixture-ok.yaml") == (
        f"{template_path}:/templates/lab-fixture-ok.yaml:ro"
    )
    assert _mount_value(argv, "/out") == f"{(output / 'out').resolve()}:/out:rw"
    template_mounts = [
        argv[index + 1]
        for index, arg in enumerate(argv)
        if arg == "-v" and ":/templates/" in argv[index + 1]
    ]
    assert template_mounts == [f"{template_path}:/templates/lab-fixture-ok.yaml:ro"]
    image_index = argv.index(config.image)
    assert argv[image_index + 1 :] == [
        "-u",
        "http://test-target:8000/ok",
        "-jsonl",
        "-o",
        "/out/nuclei.jsonl",
        "-ni",
        "-duc",
        "-nc",
        "-dr",
        "-proxy",
        "http://egress-proxy:8080",
        "-rate-limit",
        "5",
        "-c",
        "5",
        "-timeout",
        "10",
        "-retries",
        "1",
        "-t",
        "/templates/lab-fixture-ok.yaml",
    ]
    joined = " ".join(argv)
    assert "interactsh" not in joined.lower()
    assert "update-templates" not in joined


def test_nuclei_command_requires_templates(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    config = _config("nuclei")
    try:
        build_nuclei_command(
            settings,
            config,
            run_id=RUN_ID,
            target_url="http://test-target:8000/ok",
            output_dir=tmp_path,
            templates=[],
        )
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError without reviewed templates")
    without_allowlist = config.model_copy(update={"templates_allowlist": None})
    try:
        build_nuclei_command(
            settings,
            without_allowlist,
            run_id=RUN_ID,
            target_url="http://test-target:8000/ok",
            output_dir=tmp_path,
            templates=[
                AllowedNucleiTemplate(
                    id="lab-fixture-ok",
                    path=ROOT / "rules/nuclei/lab-fixture-ok.yaml",
                    sha256="0" * 64,
                )
            ],
        )
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError without templates_allowlist")


def test_bola_command_passes_credentials_by_env_name_only(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    config = _config("bola")
    output = tmp_path / "data/runs/run"
    output.mkdir(parents=True)
    config_path = output / "bola-config.json"
    config_path.write_text("{}", encoding="utf-8")
    script_path = (ROOT / "src/appsec_platform/scanners/bola_crapi.py").resolve()
    canary = "CANARY-SECRET-VALUE-NEVER-IN-ARGV"
    os.environ["CRAPI_BOLA_OWNER_PASSWORD"] = canary
    try:
        argv = build_bola_command(
            settings,
            config,
            run_id=RUN_ID,
            output_dir=output,
            config_path=config_path,
            script_path=script_path,
            env_names=[
                "CRAPI_BOLA_OWNER_EMAIL",
                "CRAPI_BOLA_OWNER_PASSWORD",
                "CRAPI_BOLA_ATTACKER_EMAIL",
                "CRAPI_BOLA_ATTACKER_PASSWORD",
            ],
        )
    finally:
        os.environ.pop("CRAPI_BOLA_OWNER_PASSWORD", None)
    _assert_common_hardening(argv, config.image)
    assert _pair(argv, "--entrypoint") == ("--entrypoint", "python")
    assert _mount_value(argv, "/in/bola.json") == f"{config_path.resolve()}:/in/bola.json:ro"
    assert _mount_value(argv, "/bola/bola_crapi.py") == (f"{script_path}:/bola/bola_crapi.py:ro")
    assert _mount_value(argv, "/out") == f"{(output / 'out').resolve()}:/out:rw"
    for name in (
        "CRAPI_BOLA_OWNER_EMAIL",
        "CRAPI_BOLA_OWNER_PASSWORD",
        "CRAPI_BOLA_ATTACKER_EMAIL",
        "CRAPI_BOLA_ATTACKER_PASSWORD",
    ):
        index = argv.index(name)
        assert argv[index - 1] == "-e"
    assert not any(arg.startswith("CRAPI_BOLA_") and "=" in arg for arg in argv)
    assert canary not in argv
    image_index = argv.index(config.image)
    assert argv[image_index + 1 :] == [
        "/bola/bola_crapi.py",
        "--config",
        "/in/bola.json",
        "--output",
        "/out/bola.json",
    ]
