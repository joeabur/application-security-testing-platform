"""DockerScannerExecutor tests with a fake runner (no Docker needed)."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from typing import Any

from appsec_platform.core.config import Settings
from appsec_platform.findings.schema import TargetRef
from appsec_platform.jobs.execution import (
    DockerScannerExecutor,
    ExecutionRequest,
    trivy_db_present,
)
from appsec_platform.jobs.runner import ProcessResult
from appsec_platform.scanners.config import ScannerConfig, load_scanners_config

ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "01900000-0000-7000-8000-0000000000dd"
TARGET = TargetRef(target_id="lab-juice-shop", scheme="http", host="juice-shop", port=3000)
FIXTURES = ROOT / "tests/fixtures/scanners"


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, Any] = {
        "data_dir": tmp_path / "data",
        "rules_dir": ROOT / "rules/semgrep",
    }
    values.update(overrides)
    return Settings(**values)


def _configs() -> dict[str, ScannerConfig]:
    return dict(load_scanners_config(ROOT / "config/scanners.yaml").scanners)


class FakeRunner:
    """Records the argv and writes the given tool output into the output dir."""

    def __init__(
        self, *, output_name: str, output_bytes: bytes | None, result: ProcessResult
    ) -> None:
        self.output_name = output_name
        self.output_bytes = output_bytes
        self.result = result
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> ProcessResult:
        self.calls.append({"argv": list(argv), **kwargs})
        # Locate the host directory mounted at /out and write the fake tool output.
        for index, arg in enumerate(argv):
            if arg == "-v" and argv[index + 1].endswith(":/out:rw"):
                out_dir = Path(argv[index + 1].rsplit(":/out:rw", 1)[0])
                out_dir.mkdir(parents=True, exist_ok=True)
                if self.output_bytes is not None:
                    (out_dir / self.output_name).write_bytes(self.output_bytes)
        return self.result


def _request(
    tmp_path: Path,
    scanner: str,
    *,
    runner: Any,
    settings_overrides: dict[str, object] | None = None,
) -> ExecutionRequest:
    settings = _settings(tmp_path, **(settings_overrides or {}))
    source = tmp_path / "data/uploads/job/src"
    source.mkdir(parents=True, exist_ok=True)
    return ExecutionRequest(
        scanner=scanner,
        run_id=RUN_ID,
        job_id="01900000-0000-7000-8000-0000000000ee",
        target=TARGET,
        source_dir=source,
        output_dir=tmp_path / "data/runs" / RUN_ID,
        config=_configs()[scanner],
        settings=settings,
        cancel_check=lambda: False,
        runner=runner,
    )


def test_semgrep_vulnerable_output_becomes_fail(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="semgrep.json",
        output_bytes=(FIXTURES / "semgrep/vulnerable.json").read_bytes(),
        result=ProcessResult(1, False, False, "", ""),
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    assert outcome.check_status == "FAIL"
    assert len(outcome.findings) == 2
    assert runner.calls[0]["timeout"] == 300
    assert runner.calls[0]["argv"][:2] == ["docker", "run"]


def test_semgrep_clean_output_becomes_pass(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="semgrep.json",
        output_bytes=(FIXTURES / "semgrep/clean.json").read_bytes(),
        result=ProcessResult(0, False, False, "", ""),
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    assert outcome.check_status == "PASS"


def test_semgrep_crash_without_output_becomes_error(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="semgrep.json",
        output_bytes=None,
        result=ProcessResult(2, False, False, "", "fatal"),
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    assert (outcome.run_status, outcome.check_status) == ("error", "ERROR")
    assert (tmp_path / "data/runs" / RUN_ID / "stderr.log").read_text() == "fatal"


def test_cancelled_semgrep_is_not_assessed(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="semgrep.json",
        output_bytes=None,
        result=ProcessResult(None, False, True, "", ""),
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "job_cancelled",
    )


def test_trivy_missing_db_is_not_assessed_and_never_runs(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        calls.append(argv)
        raise AssertionError("runner must not be called without a Trivy DB")

    outcome = DockerScannerExecutor().execute(_request(tmp_path, "trivy", runner=runner))
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "trivy_db_missing",
    )
    assert calls == []


def test_trivy_with_cached_db_runs_offline(tmp_path: Path) -> None:
    cache = tmp_path / "data/trivy-cache/db"
    cache.mkdir(parents=True)
    (cache / "trivy.db").write_bytes(b"fake")
    (cache / "metadata.json").write_text("{}")
    assert trivy_db_present(tmp_path / "data/trivy-cache")
    assert not trivy_db_present(tmp_path / "data/nope")
    (cache / "metadata.json").unlink()
    assert not trivy_db_present(tmp_path / "data/trivy-cache")
    (cache / "metadata.json").write_text("{}")

    runner = FakeRunner(
        output_name="trivy.json",
        output_bytes=(FIXTURES / "trivy/clean.json").read_bytes(),
        result=ProcessResult(0, False, False, "", ""),
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "trivy", runner=runner))
    assert outcome.check_status == "PASS"
    argv = runner.calls[0]["argv"]
    assert "--offline-scan" in argv
    assert "--skip-db-update" in argv
    assert "--cache-dir" in argv


def test_unknown_scanner_is_error(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="x", output_bytes=None, result=ProcessResult(0, False, False, "", "")
    )
    request = replace(_request(tmp_path, "semgrep", runner=runner), scanner="nuclei")
    outcome = DockerScannerExecutor().execute(request)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "unsupported_scanner_nuclei",
    )
    assert runner.calls == []


def test_output_dir_exists_and_is_writable_before_runner_launches(tmp_path: Path) -> None:
    seen: dict[str, bool] = {}

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        for index, arg in enumerate(argv):
            if arg == "-v" and argv[index + 1].endswith(":/out:rw"):
                out_dir = Path(argv[index + 1].rsplit(":/out:rw", 1)[0])
                seen["exists"] = out_dir.is_dir()
                seen["writable"] = os.access(out_dir, os.W_OK)
        return ProcessResult(2, False, False, "", "boom")

    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    assert seen == {"exists": True, "writable": True}
    assert (outcome.run_status, outcome.check_status) == ("error", "ERROR")
