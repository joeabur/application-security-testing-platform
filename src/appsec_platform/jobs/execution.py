"""Scanner execution: builds the fixed docker command and parses the result."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from appsec_platform.core.config import Settings
from appsec_platform.findings.schema import TargetRef
from appsec_platform.jobs.docker import (
    SEMGREP_OUTPUT_NAME,
    TRIVY_OUTPUT_NAME,
    build_force_remove_command,
    build_semgrep_command,
    build_trivy_command,
    container_name,
)
from appsec_platform.jobs.runner import ProcessResult, run_command
from appsec_platform.scanners.base import ScanOutcome
from appsec_platform.scanners.config import ScannerConfig
from appsec_platform.scanners.semgrep import parse_semgrep_output
from appsec_platform.scanners.trivy import parse_trivy_output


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


class ScannerExecutor(Protocol):
    def execute(self, request: ExecutionRequest) -> ScanOutcome: ...


def trivy_db_present(cache_dir: Path) -> bool:
    """The offline Trivy cache is usable only when the vulnerability DB exists."""
    return (cache_dir / "db" / "trivy.db").is_file() and (
        cache_dir / "db" / "metadata.json"
    ).is_file()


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
        return ScanOutcome.error(f"unsupported_scanner_{scanner}")


__all__ = [
    "DockerScannerExecutor",
    "ExecutionRequest",
    "ScannerExecutor",
    "container_name",
    "run_command",
    "trivy_db_present",
]
