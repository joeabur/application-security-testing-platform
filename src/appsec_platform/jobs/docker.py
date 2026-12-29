"""Fixed ``docker run`` argv builders for scanner containers.

Every argument is built from validated configuration, server-generated UUIDs or
paths under the platform data directory. No request/user text is passed.
Commands are always argv lists executed without a shell.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from appsec_platform.core.config import Settings
from appsec_platform.scanners.config import ScannerConfig
from appsec_platform.scanners.nuclei import AllowedNucleiTemplate

# Fixed container hardening flags applied to every scanner container.
CAP_DROP = "ALL"
SECURITY_OPT = "no-new-privileges"
TMPFS_OPTIONS = "/tmp:rw,noexec,nosuid,size=64m"  # noqa: S108 - container tmpfs, not host path
# ZAP runs a JVM and writes its home/session files under /tmp; 64 MiB is too small.
ZAP_TMPFS_OPTIONS = "/tmp:rw,noexec,nosuid,size=256m"  # noqa: S108 - container tmpfs
PIDS_LIMIT = "256"
MEMORY_LIMIT = "1g"
CPU_LIMIT = "1.0"

SEMGREP_OUTPUT_NAME = "semgrep.json"
TRIVY_OUTPUT_NAME = "trivy.json"
ZAP_OUTPUT_NAME = "zap.json"
NUCLEI_OUTPUT_NAME = "nuclei.jsonl"
BOLA_OUTPUT_NAME = "bola.json"

# Fixed ZAP baseline parameters: spider at most 1 minute, passive-scan wait at
# most 3 minutes (so 1 + 3 stays below the 300 s container timeout in the
# normal case). Passive baseline profile only: no active scan rules.
ZAP_SPIDER_MINUTES = "1"
ZAP_PASSIVE_WAIT_MINUTES = "3"
# Fixed, low request rate for Nuclei; well below the allowlist token bucket.
NUCLEI_RATE_LIMIT = "5"
NUCLEI_CONCURRENCY = "5"
NUCLEI_TIMEOUT_SECONDS = "10"
NUCLEI_RETRIES = "1"
BOLA_SCRIPT_CONTAINER_PATH = "/bola/bola_crapi.py"
BOLA_CONFIG_CONTAINER_PATH = "/in/bola.json"
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


@dataclass(frozen=True)
class Mount:
    host: Path
    container: str
    read_only: bool = True

    def to_args(self) -> list[str]:
        suffix = ":ro" if self.read_only else ":rw"
        return ["-v", f"{self.host}:{self.container}{suffix}"]


def container_name(run_id: str) -> str:
    return f"appsec-scan-{run_id}"


def artifact_dir(output_dir: Path) -> Path:
    """Host directory mounted read-write into the scanner container.

    It is a subdirectory of the per-run directory so worker-written logs and
    BOLA config live outside the scanner's bind mount.
    """
    return output_dir / "out"


def docker_base_argv(
    settings: Settings,
    *,
    image: str,
    run_id: str,
    mounts: list[Mount],
    env: dict[str, str] | None = None,
    env_passthrough: Sequence[str] | None = None,
    entrypoint: str | None = None,
    tmpfs: str = TMPFS_OPTIONS,
) -> list[str]:
    """Build the fixed, hardened ``docker run`` prefix (everything before args).

    ``env_passthrough`` names environment variables whose values are inherited
    from the worker process (``docker run -e NAME``), so secret values never
    appear on the command line.
    """
    uid = os.getuid()
    gid = os.getgid()
    if uid == 0 or gid == 0:
        raise ValueError("refusing to run scanner containers as root; run the worker as non-root")
    argv = [
        settings.docker_bin,
        "run",
        "--rm",
        "--name",
        container_name(run_id),
        "--network",
        settings.scan_network,
        "--cap-drop",
        CAP_DROP,
        "--security-opt",
        SECURITY_OPT,
        "--read-only",
        "--tmpfs",
        tmpfs,
        "--pids-limit",
        PIDS_LIMIT,
        "--memory",
        MEMORY_LIMIT,
        "--cpus",
        CPU_LIMIT,
        "--user",
        f"{uid}:{gid}",
        "-e",
        f"HTTP_PROXY={settings.proxy_url}",
        "-e",
        f"HTTPS_PROXY={settings.proxy_url}",
        "-e",
        f"http_proxy={settings.proxy_url}",
        "-e",
        f"https_proxy={settings.proxy_url}",
        "-e",
        "NO_PROXY=",
        "-e",
        "HOME=/tmp",
    ]
    for key, value in (env or {}).items():
        argv.extend(["-e", f"{key}={value}"])
    for name in env_passthrough or ():
        argv.extend(["-e", name])
    for mount in mounts:
        argv.extend(mount.to_args())
    if entrypoint is not None:
        argv.extend(["--entrypoint", entrypoint])
    argv.append(image)
    return argv


def build_semgrep_command(
    settings: Settings,
    config: ScannerConfig,
    *,
    run_id: str,
    source_dir: Path,
    output_dir: Path,
) -> list[str]:
    if not config.rules_file:
        raise ValueError("semgrep scanner config requires rules_file")
    rules_path = (settings.rules_dir / config.rules_file).resolve()
    argv = docker_base_argv(
        settings,
        image=config.image,
        run_id=run_id,
        mounts=[
            Mount(source_dir.resolve(), "/src", read_only=True),
            Mount(rules_path, "/rules.yaml", read_only=True),
            Mount(artifact_dir(output_dir).resolve(), "/out", read_only=False),
        ],
        env={"SEMGREP_SEND_METRICS": "off"},
        entrypoint="semgrep",
    )
    argv.extend(
        [
            "scan",
            "--config",
            "/rules.yaml",
            "--json",
            "--output",
            f"/out/{SEMGREP_OUTPUT_NAME}",
            "--error",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "/src",
        ]
    )
    return argv


def build_trivy_command(
    settings: Settings,
    config: ScannerConfig,
    *,
    run_id: str,
    source_dir: Path,
    output_dir: Path,
    cache_dir: Path,
) -> list[str]:
    argv = docker_base_argv(
        settings,
        image=config.image,
        run_id=run_id,
        mounts=[
            Mount(source_dir.resolve(), "/src", read_only=True),
            Mount(cache_dir.resolve(), "/cache", read_only=True),
            Mount(artifact_dir(output_dir).resolve(), "/out", read_only=False),
        ],
    )
    argv.extend(
        [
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
            f"/out/{TRIVY_OUTPUT_NAME}",
            "/src",
        ]
    )
    return argv


def build_zap_command(
    settings: Settings,
    config: ScannerConfig,
    *,
    run_id: str,
    target_url: str,
    output_dir: Path,
) -> list[str]:
    """Passive ZAP baseline through the egress proxy (no active scan rules)."""
    proxy = urlsplit(settings.proxy_url)
    hostname = proxy.hostname or ""
    if proxy.scheme != "http" or proxy.port is None or not _HOSTNAME_RE.match(hostname):
        raise ValueError("zap requires an http proxy URL with hostname and explicit port")
    zap_options = " ".join(
        [
            "-dir /tmp/zap-home",
            "-silent",
            "-config connection.proxyChain.enabled=true",
            f"-config connection.proxyChain.hostName={hostname}",
            f"-config connection.proxyChain.port={proxy.port}",
        ]
    )
    argv = docker_base_argv(
        settings,
        image=config.image,
        run_id=run_id,
        mounts=[Mount(artifact_dir(output_dir).resolve(), "/zap/wrk", read_only=False)],
        entrypoint="zap-baseline.py",
        tmpfs=ZAP_TMPFS_OPTIONS,
    )
    argv.extend(
        [
            "-t",
            target_url,
            "-J",
            ZAP_OUTPUT_NAME,
            "-m",
            ZAP_SPIDER_MINUTES,
            "-T",
            ZAP_PASSIVE_WAIT_MINUTES,
            "-z",
            zap_options,
        ]
    )
    return argv


def build_nuclei_command(
    settings: Settings,
    config: ScannerConfig,
    *,
    run_id: str,
    target_url: str,
    output_dir: Path,
    templates: Sequence[AllowedNucleiTemplate],
) -> list[str]:
    if not config.templates_allowlist:
        raise ValueError("nuclei scanner config requires templates_allowlist")
    if not templates:
        raise ValueError("nuclei requires at least one reviewed template")
    mounts = [
        Mount(template.path, f"/templates/{template.id}.yaml", read_only=True)
        for template in templates
    ]
    mounts.append(Mount(artifact_dir(output_dir).resolve(), "/out", read_only=False))
    argv = docker_base_argv(
        settings,
        image=config.image,
        run_id=run_id,
        mounts=mounts,
        entrypoint="nuclei",
    )
    argv.extend(
        [
            "-u",
            target_url,
            "-jsonl",
            "-o",
            f"/out/{NUCLEI_OUTPUT_NAME}",
            "-ni",
            "-duc",
            "-nc",
            "-dr",
            "-proxy",
            settings.proxy_url,
            "-rate-limit",
            NUCLEI_RATE_LIMIT,
            "-c",
            NUCLEI_CONCURRENCY,
            "-timeout",
            NUCLEI_TIMEOUT_SECONDS,
            "-retries",
            NUCLEI_RETRIES,
        ]
    )
    for template in templates:
        argv.extend(["-t", f"/templates/{template.id}.yaml"])
    return argv


def build_bola_command(
    settings: Settings,
    config: ScannerConfig,
    *,
    run_id: str,
    output_dir: Path,
    config_path: Path,
    script_path: Path,
    env_names: Sequence[str],
) -> list[str]:
    argv = docker_base_argv(
        settings,
        image=config.image,
        run_id=run_id,
        mounts=[
            Mount(config_path.resolve(), BOLA_CONFIG_CONTAINER_PATH, read_only=True),
            Mount(script_path.resolve(), BOLA_SCRIPT_CONTAINER_PATH, read_only=True),
            Mount(artifact_dir(output_dir).resolve(), "/out", read_only=False),
        ],
        env_passthrough=list(env_names),
        entrypoint="python",
    )
    argv.extend(
        [
            BOLA_SCRIPT_CONTAINER_PATH,
            "--config",
            BOLA_CONFIG_CONTAINER_PATH,
            "--output",
            f"/out/{BOLA_OUTPUT_NAME}",
        ]
    )
    return argv


def build_force_remove_command(settings: Settings, run_id: str) -> list[str]:
    """Argv used to stop a running scanner container after cancellation/timeout."""
    return [settings.docker_bin, "rm", "--force", container_name(run_id)]
