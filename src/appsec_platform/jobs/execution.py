"""Scanner execution: builds the fixed docker command and parses the result."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import yaml

from appsec_platform.core.config import Settings
from appsec_platform.findings.redact import Redactor, load_redactor
from appsec_platform.findings.schema import TargetRef
from appsec_platform.jobs.docker import (
    BOLA_OUTPUT_NAME,
    NUCLEI_OUTPUT_NAME,
    SEMGREP_OUTPUT_NAME,
    TRIVY_OUTPUT_NAME,
    ZAP_OUTPUT_NAME,
    build_bola_command,
    build_force_remove_command,
    build_nuclei_command,
    build_semgrep_command,
    build_trivy_command,
    build_zap_command,
    container_name,
)
from appsec_platform.jobs.runner import ProcessResult, run_command
from appsec_platform.scanners.base import ScanOutcome
from appsec_platform.scanners.bola import parse_bola_output
from appsec_platform.scanners.bola_config import BolaConfig, bola_env_names
from appsec_platform.scanners.config import ScannerConfig
from appsec_platform.scanners.nuclei import (
    NucleiAllowlistError,
    parse_nuclei_output,
    resolve_nuclei_templates,
)
from appsec_platform.scanners.semgrep import parse_semgrep_output
from appsec_platform.scanners.trivy import parse_trivy_output
from appsec_platform.scanners.zap import parse_zap_output


@dataclass(frozen=True)
class ExecutionRequest:
    scanner: str
    run_id: str
    job_id: str
    target: TargetRef
    source_dir: Path
    output_dir: Path
    config: ScannerConfig
    settings: Settings
    cancel_check: Callable[[], bool]
    runner: Callable[..., ProcessResult]
    # Dynamic scanners test an allowlisted target URL and need no upload; the
    # worker derives and scope-checks it before creating the request.
    target_url: str = ""
    # BOLA-specific inputs, prepared per run by the worker.
    bola_config: BolaConfig | None = None
    bola_config_path: Path | None = None


class ScannerExecutor(Protocol):
    def execute(self, request: ExecutionRequest) -> ScanOutcome: ...


def trivy_db_present(cache_dir: Path) -> bool:
    """The offline Trivy cache is usable only when the vulnerability DB exists."""
    return (cache_dir / "db" / "trivy.db").is_file() and (
        cache_dir / "db" / "metadata.json"
    ).is_file()


def _load_redactor(settings: Settings) -> Redactor | None:
    """Load redaction rules; ``None`` means invalid config (never run unredacted)."""
    try:
        return load_redactor(settings.redaction_config_path)
    except (OSError, yaml.YAMLError, ValueError):
        return None


class DockerScannerExecutor:
    """Runs the scanner inside a locked-down container via ``docker run`` argv."""

    def _run(self, request: ExecutionRequest, argv: list[str]) -> ProcessResult:
        settings = request.settings
        remove_argv = build_force_remove_command(settings, request.run_id)
        # Create the bind-mounted output directory as the host user *before*
        # `docker run`; otherwise the Docker daemon creates it (often owned by
        # root) and the non-root scanner container cannot write its output.
        request.output_dir.mkdir(parents=True, exist_ok=True)

        def cancel_hook() -> None:
            # Removing the container stops the actual scanner; terminating the
            # local `docker run` client alone would leave it running.
            subprocess.run(  # noqa: S603 - fixed argv, no shell
                remove_argv,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )

        result = request.runner(
            argv,
            timeout=request.config.timeout_seconds,
            cancel_check=request.cancel_check,
            cancel_hook=cancel_hook,
        )
        (request.output_dir / "stdout.log").write_text(result.stdout, encoding="utf-8")
        (request.output_dir / "stderr.log").write_text(result.stderr, encoding="utf-8")
        return result

    def _read_output(self, path: Path) -> bytes | None:
        return path.read_bytes() if path.is_file() else None

    def _execute_zap(self, request: ExecutionRequest) -> ScanOutcome:
        if not request.target_url:
            return ScanOutcome.error("target_url_missing")
        redactor = _load_redactor(request.settings)
        if redactor is None:
            return ScanOutcome.error("redaction_config_invalid")
        try:
            argv = build_zap_command(
                request.settings,
                request.config,
                run_id=request.run_id,
                target_url=request.target_url,
                output_dir=request.output_dir,
            )
        except ValueError:
            return ScanOutcome.error("zap_proxy_config_invalid")
        result = self._run(request, argv)
        if result.cancelled:
            return ScanOutcome.not_assessed("job_cancelled")
        return parse_zap_output(
            self._read_output(request.output_dir / ZAP_OUTPUT_NAME),
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            target=request.target,
            scan_run_id=request.run_id,
            tool_version=request.config.tool_version,
            redactor=redactor,
            stdout=result.stdout,
            proxy_url=request.settings.proxy_url,
            created_at=datetime.now(UTC),
        )

    def _execute_nuclei(self, request: ExecutionRequest) -> ScanOutcome:
        if not request.target_url:
            return ScanOutcome.error("target_url_missing")
        if not request.config.templates_allowlist:
            return ScanOutcome.error("nuclei_allowlist_invalid")
        redactor = _load_redactor(request.settings)
        if redactor is None:
            return ScanOutcome.error("redaction_config_invalid")
        allowlist_path = request.settings.nuclei_templates_dir / request.config.templates_allowlist
        try:
            templates = resolve_nuclei_templates(allowlist_path)
        except NucleiAllowlistError:
            return ScanOutcome.error("nuclei_allowlist_invalid")
        argv = build_nuclei_command(
            request.settings,
            request.config,
            run_id=request.run_id,
            target_url=request.target_url,
            output_dir=request.output_dir,
            templates=templates,
        )
        result = self._run(request, argv)
        if result.cancelled:
            return ScanOutcome.not_assessed("job_cancelled")
        return parse_nuclei_output(
            self._read_output(request.output_dir / NUCLEI_OUTPUT_NAME),
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            target=request.target,
            scan_run_id=request.run_id,
            tool_version=request.config.tool_version,
            redactor=redactor,
            stdout=result.stdout,
            created_at=datetime.now(UTC),
        )

    def _execute_bola(self, request: ExecutionRequest) -> ScanOutcome:
        if (
            not request.target_url
            or request.bola_config is None
            or request.bola_config_path is None
        ):
            return ScanOutcome.error("bola_config_missing")
        redactor = _load_redactor(request.settings)
        if redactor is None:
            return ScanOutcome.error("redaction_config_invalid")
        argv = build_bola_command(
            request.settings,
            request.config,
            run_id=request.run_id,
            output_dir=request.output_dir,
            config_path=request.bola_config_path,
            script_path=(Path(__file__).resolve().parents[1] / "scanners" / "bola_crapi.py"),
            env_names=bola_env_names(request.bola_config),
        )
        result = self._run(request, argv)
        if result.cancelled:
            return ScanOutcome.not_assessed("job_cancelled")
        return parse_bola_output(
            self._read_output(request.output_dir / BOLA_OUTPUT_NAME),
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            target=request.target,
            scan_run_id=request.run_id,
            tool_version=request.config.tool_version,
            redactor=redactor,
            check=request.bola_config.check,
            target_base_url=request.target_url,
            created_at=datetime.now(UTC),
        )

    def execute(self, request: ExecutionRequest) -> ScanOutcome:
        settings = request.settings
        scanner = request.scanner
        if scanner == "semgrep":
            argv = build_semgrep_command(
                settings,
                request.config,
                run_id=request.run_id,
                source_dir=request.source_dir,
                output_dir=request.output_dir,
            )
            result = self._run(request, argv)
            if result.cancelled:
                return ScanOutcome.not_assessed("job_cancelled")
            output_path = request.output_dir / SEMGREP_OUTPUT_NAME
            output = output_path.read_bytes() if output_path.is_file() else None
            return parse_semgrep_output(
                output,
                exit_code=result.exit_code,
                timed_out=result.timed_out,
                target=request.target,
                scan_run_id=request.run_id,
                tool_version=request.config.tool_version,
                created_at=datetime.now(UTC),
            )
        if scanner == "trivy":
            cache_dir = settings.data_dir / (request.config.cache_subdir or "trivy-cache")
            if not trivy_db_present(cache_dir):
                return ScanOutcome.not_assessed("trivy_db_missing")
            argv = build_trivy_command(
                settings,
                request.config,
                run_id=request.run_id,
                source_dir=request.source_dir,
                output_dir=request.output_dir,
                cache_dir=cache_dir,
            )
            result = self._run(request, argv)
            if result.cancelled:
                return ScanOutcome.not_assessed("job_cancelled")
            output_path = request.output_dir / TRIVY_OUTPUT_NAME
            output = output_path.read_bytes() if output_path.is_file() else None
            return parse_trivy_output(
                output,
                exit_code=result.exit_code,
                timed_out=result.timed_out,
                target=request.target,
                scan_run_id=request.run_id,
                tool_version=request.config.tool_version,
                created_at=datetime.now(UTC),
            )
        if scanner == "zap":
            return self._execute_zap(request)
        if scanner == "nuclei":
            return self._execute_nuclei(request)
        if scanner == "bola":
            return self._execute_bola(request)
        return ScanOutcome.error(f"unsupported_scanner_{scanner}")


__all__ = [
    "DockerScannerExecutor",
    "ExecutionRequest",
    "ScannerExecutor",
    "container_name",
    "run_command",
    "trivy_db_present",
]
