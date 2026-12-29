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
from appsec_platform.scanners.bola_config import BolaConfig, load_bola_config
from appsec_platform.scanners.config import ScannerConfig, load_scanners_config

ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "01900000-0000-7000-8000-0000000000dd"
TARGET = TargetRef(target_id="lab-juice-shop", scheme="http", host="juice-shop", port=3000)
CRAPI_TARGET = TargetRef(target_id="lab-crapi", scheme="http", host="crapi-web", port=80)
FIXTURES = ROOT / "tests/fixtures/scanners"


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, Any] = {
        "data_dir": tmp_path / "data",
        "rules_dir": ROOT / "rules/semgrep",
        "nuclei_templates_dir": ROOT / "rules/nuclei",
        "redaction_config_path": ROOT / "config/redaction.yaml",
        "bola_config_path": ROOT / "config/bola_crapi.yaml",
    }
    values.update(overrides)
    return Settings(**values)


def _configs() -> dict[str, ScannerConfig]:
    return dict(load_scanners_config(ROOT / "config/scanners.yaml").scanners)


class FakeRunner:
    """Records the argv and writes the given tool output into the output dir."""

    def __init__(
        self,
        *,
        output_name: str,
        output_bytes: bytes | None,
        result: ProcessResult,
        mount_suffix: str = ":/out:rw",
    ) -> None:
        self.output_name = output_name
        self.output_bytes = output_bytes
        self.result = result
        self.mount_suffix = mount_suffix
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> ProcessResult:
        self.calls.append({"argv": list(argv), **kwargs})
        # Locate the host directory mounted for output and write the fake tool output.
        for index, arg in enumerate(argv):
            if arg == "-v" and argv[index + 1].endswith(self.mount_suffix):
                out_dir = Path(argv[index + 1].rsplit(self.mount_suffix, 1)[0])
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
    target: TargetRef = TARGET,
    target_url: str = "http://juice-shop:3000/",
    bola_config: BolaConfig | None = None,
    bola_config_path: Path | None = None,
) -> ExecutionRequest:
    settings = _settings(tmp_path, **(settings_overrides or {}))
    source = tmp_path / "data/uploads/job/src"
    source.mkdir(parents=True, exist_ok=True)
    return ExecutionRequest(
        scanner=scanner,
        run_id=RUN_ID,
        job_id="01900000-0000-7000-8000-0000000000ee",
        target=target,
        source_dir=source,
        output_dir=tmp_path / "data/runs" / RUN_ID,
        config=_configs()[scanner],
        settings=settings,
        cancel_check=lambda: False,
        runner=runner,
        target_url=target_url,
        bola_config=bola_config,
        bola_config_path=bola_config_path,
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
    request = replace(_request(tmp_path, "semgrep", runner=runner), scanner="masscan")
    outcome = DockerScannerExecutor().execute(request)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "unsupported_scanner_masscan",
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


def _out_dir_from_argv(argv: list[str], suffix: str = ":/out:rw") -> Path:
    for index, arg in enumerate(argv):
        if arg == "-v" and argv[index + 1].endswith(suffix):
            return Path(argv[index + 1].rsplit(suffix, 1)[0])
    raise AssertionError("no output mount in argv")


def test_scanner_mount_is_only_the_out_subdirectory(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="semgrep.json",
        output_bytes=(FIXTURES / "semgrep/clean.json").read_bytes(),
        result=ProcessResult(0, False, False, "", ""),
    )
    request = _request(tmp_path, "semgrep", runner=runner)
    outcome = DockerScannerExecutor().execute(request)
    assert outcome.check_status == "PASS"
    mounted = _out_dir_from_argv(runner.calls[0]["argv"])
    assert mounted == (request.output_dir / "out").resolve()
    # Worker-written logs live outside the scanner's read-write mount.
    assert (request.output_dir / "stdout.log").is_file()
    assert (request.output_dir / "stderr.log").is_file()
    assert not (request.output_dir / "out" / "stdout.log").exists()


def test_symlinked_tool_output_is_not_followed(tmp_path: Path) -> None:
    victim = tmp_path / "victim.json"
    victim.write_bytes((FIXTURES / "semgrep/clean.json").read_bytes())

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        out_dir = _out_dir_from_argv(argv)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "semgrep.json").symlink_to(victim)
        return ProcessResult(0, False, False, "", "")

    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    # The symlink is not read: a clean exit without a regular output is an error.
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "missing_output",
    )
    assert victim.read_bytes() == (FIXTURES / "semgrep/clean.json").read_bytes()


def test_symlinked_worker_logs_are_not_followed(tmp_path: Path) -> None:
    victim = tmp_path / "victim.log"
    victim.write_text("original content", encoding="utf-8")
    output_dir = tmp_path / "data/runs" / RUN_ID
    output_dir.mkdir(parents=True)
    (output_dir / "stdout.log").symlink_to(victim)
    (output_dir / "stderr.log").symlink_to(victim)
    runner = FakeRunner(
        output_name="semgrep.json",
        output_bytes=(FIXTURES / "semgrep/clean.json").read_bytes(),
        result=ProcessResult(0, False, False, "worker stdout", "worker stderr"),
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    assert outcome.check_status == "PASS"
    assert victim.read_text(encoding="utf-8") == "original content"


def test_symlinked_artifact_directory_is_refused_before_runner(tmp_path: Path) -> None:
    victim_dir = tmp_path / "victim-dir"
    victim_dir.mkdir()
    output_dir = tmp_path / "data/runs" / RUN_ID
    output_dir.mkdir(parents=True)
    (output_dir / "out").symlink_to(victim_dir)
    calls: list[list[str]] = []

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        calls.append(argv)
        raise AssertionError("runner must not run with a symlinked artifact directory")

    try:
        DockerScannerExecutor().execute(_request(tmp_path, "semgrep", runner=runner))
    except OSError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("symlinked artifact directory was accepted")
    assert calls == []


# ------------------------------------------------------------- dynamic scanners


def test_zap_vulnerable_fixture_becomes_fail(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="zap.json",
        output_bytes=(FIXTURES / "zap/juice-shop-baseline.json").read_bytes(),
        result=ProcessResult(2, False, False, "baseline done", ""),
        mount_suffix=":/zap/wrk:rw",
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "zap", runner=runner))
    assert outcome.check_status == "FAIL"
    assert outcome.exit_code == 2
    assert len(outcome.findings) == 15
    call = runner.calls[0]
    assert call["timeout"] == 300
    argv = call["argv"]
    assert "--entrypoint" in argv and "zap-baseline.py" in argv
    assert "-t" in argv and argv[argv.index("-t") + 1] == "http://juice-shop:3000/"
    assert (tmp_path / "data/runs" / RUN_ID / "stdout.log").read_text() == "baseline done"


def test_zap_proxy_unavailable_is_not_assessed(tmp_path: Path) -> None:
    stdout = (FIXTURES / "zap/proxy_dns_failed.stdout.log").read_text(encoding="utf-8")
    runner = FakeRunner(
        output_name="zap.json",
        output_bytes=None,
        result=ProcessResult(3, False, False, stdout, ""),
        mount_suffix=":/zap/wrk:rw",
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "zap", runner=runner))
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "proxy_unavailable",
    )


def test_zap_invalid_redaction_config_is_error_and_never_runs(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        calls.append(argv)
        raise AssertionError("runner must not be called with an invalid redaction config")

    outcome = DockerScannerExecutor().execute(
        _request(
            tmp_path,
            "zap",
            runner=runner,
            settings_overrides={"redaction_config_path": tmp_path / "missing.yaml"},
        )
    )
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "redaction_config_invalid",
    )
    assert calls == []


def test_zap_cancelled_is_not_assessed(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="zap.json",
        output_bytes=None,
        result=ProcessResult(None, False, True, "", ""),
        mount_suffix=":/zap/wrk:rw",
    )
    outcome = DockerScannerExecutor().execute(_request(tmp_path, "zap", runner=runner))
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "job_cancelled",
    )


def test_nuclei_trigger_and_clean_fixtures(tmp_path: Path) -> None:
    trigger = FakeRunner(
        output_name="nuclei.jsonl",
        output_bytes=(FIXTURES / "nuclei/trigger.jsonl").read_bytes(),
        result=ProcessResult(0, False, False, "", ""),
    )
    request = _request(
        tmp_path,
        "nuclei",
        runner=trigger,
        target_url="http://test-target:8000/ok",
    )
    outcome = DockerScannerExecutor().execute(request)
    assert outcome.check_status == "FAIL"
    assert len(outcome.findings) == 1
    argv = trigger.calls[0]["argv"]
    assert "/templates/lab-fixture-ok.yaml:ro" in " ".join(argv)
    assert argv[argv.index("-u") + 1] == "http://test-target:8000/ok"
    assert trigger.calls[0]["timeout"] == 120

    clean = FakeRunner(
        output_name="nuclei.jsonl",
        output_bytes=(FIXTURES / "nuclei/clean.jsonl").read_bytes(),
        result=ProcessResult(0, False, False, "", ""),
    )
    clean_outcome = DockerScannerExecutor().execute(
        _request(tmp_path, "nuclei", runner=clean, target_url="http://test-target:8000/ok")
    )
    assert (clean_outcome.run_status, clean_outcome.check_status) == ("completed", "PASS")


def test_nuclei_proxy_down_and_crash(tmp_path: Path) -> None:
    stdout = (FIXTURES / "nuclei/proxy_down.log").read_text(encoding="utf-8")
    proxy_down = FakeRunner(
        output_name="nuclei.jsonl",
        output_bytes=None,
        result=ProcessResult(1, False, False, stdout, ""),
    )
    outcome = DockerScannerExecutor().execute(
        _request(tmp_path, "nuclei", runner=proxy_down, target_url="http://test-target:8000/ok")
    )
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "not_assessed",
        "NOT_ASSESSED",
        "proxy_unavailable",
    )
    crash = FakeRunner(
        output_name="nuclei.jsonl",
        output_bytes=None,
        result=ProcessResult(1, False, False, "[FTL] boom", ""),
    )
    crash_outcome = DockerScannerExecutor().execute(
        _request(tmp_path, "nuclei", runner=crash, target_url="http://test-target:8000/ok")
    )
    assert (crash_outcome.run_status, crash_outcome.check_status, crash_outcome.reason) == (
        "error",
        "ERROR",
        "nuclei_exit_code_1",
    )


def test_nuclei_invalid_allowlist_is_error_and_never_runs(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        calls.append(argv)
        raise AssertionError("runner must not be called with an invalid template allowlist")

    outcome = DockerScannerExecutor().execute(
        _request(
            tmp_path,
            "nuclei",
            runner=runner,
            settings_overrides={"nuclei_templates_dir": tmp_path / "no-templates"},
        )
    )
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "nuclei_allowlist_invalid",
    )
    assert calls == []


def _bola_request(tmp_path: Path, runner: Any) -> ExecutionRequest:
    config = load_bola_config(ROOT / "config/bola_crapi.yaml")
    config_path = tmp_path / "data/runs" / RUN_ID / "bola-config.json"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("{}", encoding="utf-8")
    return _request(
        tmp_path,
        "bola",
        runner=runner,
        target=CRAPI_TARGET,
        target_url="http://crapi-web:80",
        bola_config=config,
        bola_config_path=config_path,
    )


def test_bola_fail_fixture_becomes_fail(tmp_path: Path) -> None:
    runner = FakeRunner(
        output_name="bola.json",
        output_bytes=(FIXTURES / "bola/fail.json").read_bytes(),
        result=ProcessResult(0, False, False, "", ""),
    )
    request = _bola_request(tmp_path, runner)
    outcome = DockerScannerExecutor().execute(request)
    assert (outcome.run_status, outcome.check_status) == ("completed", "FAIL")
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding["sources"][0]["tool"] == "bola"
    assert finding["location"]["url"].startswith("http://crapi-web:80/identity/api/v2/vehicle/")
    call = runner.calls[0]
    assert call["timeout"] == 60
    argv = call["argv"]
    for name in (
        "CRAPI_BOLA_OWNER_EMAIL",
        "CRAPI_BOLA_OWNER_PASSWORD",
        "CRAPI_BOLA_ATTACKER_EMAIL",
        "CRAPI_BOLA_ATTACKER_PASSWORD",
    ):
        assert name in argv


def test_bola_pass_not_assessed_and_error_fixtures(tmp_path: Path) -> None:
    cases = {
        "pass.json": ("completed", "PASS"),
        "not_assessed.json": ("not_assessed", "NOT_ASSESSED"),
        "error.json": ("error", "ERROR"),
    }
    for fixture, expected in cases.items():
        runner = FakeRunner(
            output_name="bola.json",
            output_bytes=(FIXTURES / "bola" / fixture).read_bytes(),
            result=ProcessResult(0, False, False, "", ""),
        )
        outcome = DockerScannerExecutor().execute(_bola_request(tmp_path, runner))
        assert (outcome.run_status, outcome.check_status) == expected, fixture


def test_bola_missing_preflight_inputs_is_error(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str], **kwargs: Any) -> ProcessResult:
        calls.append(argv)
        raise AssertionError("runner must not run without BOLA preflight inputs")

    request = replace(_bola_request(tmp_path, runner), bola_config=None)
    outcome = DockerScannerExecutor().execute(request)
    assert (outcome.run_status, outcome.check_status, outcome.reason) == (
        "error",
        "ERROR",
        "bola_config_missing",
    )
    assert calls == []
