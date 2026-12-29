"""Shell-free subprocess runner: metacharacters are data, timeouts and cancellation work."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from appsec_platform.jobs.runner import run_command

_PRINT_ARGV = 'import sys; print(sys.argv[1], end="")'


@pytest.mark.parametrize(
    "payload",
    [
        "plain value",
        "; touch {p}",
        "$(touch {p})",
        "`touch {p}`",
        "x && touch {p}",
        "x || touch {p}",
        "x | touch {p}",
        "x > {p}",
        "x\ntouch {p}",
        "'; touch {p}; '",
        '" && touch {p} && echo "',
    ],
)
def test_shell_metacharacters_are_never_interpreted(tmp_path: Path, payload: str) -> None:
    marker = tmp_path / "pwned"
    value = payload.format(p=marker)
    result = run_command([sys.executable, "-c", _PRINT_ARGV, value], timeout=10)
    assert result.exit_code == 0
    assert result.stdout == value
    assert result.timed_out is False
    assert result.cancelled is False
    assert not marker.exists()


def test_string_argv_is_rejected() -> None:
    with pytest.raises(TypeError):
        run_command("echo hi", timeout=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        run_command([], timeout=1)
    with pytest.raises(TypeError):
        run_command([sys.executable, 1], timeout=1)  # type: ignore[list-item]


def test_nonpositive_timeout_is_rejected() -> None:
    with pytest.raises(ValueError):
        run_command([sys.executable, "-c", "pass"], timeout=0)


def test_exit_code_and_stderr_are_captured() -> None:
    result = run_command(
        [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(7)"], timeout=10
    )
    assert result.exit_code == 7
    assert result.stderr == "boom"
    assert result.timed_out is False


def test_timeout_kills_process() -> None:
    result = run_command([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.4)
    assert result.timed_out is True
    assert result.cancelled is False
    assert result.exit_code is None


def test_cancel_calls_hook_and_stops_process() -> None:
    calls: list[str] = []

    def cancel_check() -> bool:
        return True

    def cancel_hook() -> None:
        calls.append("removed")

    result = run_command(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=30,
        cancel_check=cancel_check,
        cancel_hook=cancel_hook,
    )
    assert result.cancelled is True
    assert result.timed_out is False
    assert calls == ["removed"]


def test_cancel_hook_failure_does_not_leak_process() -> None:
    def failing_hook() -> None:
        raise RuntimeError("docker rm failed")

    result = run_command(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=30,
        cancel_check=lambda: True,
        cancel_hook=failing_hook,
    )
    assert result.cancelled is True


def test_output_is_capped() -> None:
    result = run_command(
        [sys.executable, "-c", "print('A' * 5000)"], timeout=10, max_output_chars=100
    )
    assert result.exit_code == 0
    assert result.stdout.startswith("A" * 100)
    assert result.stdout.endswith("…[truncated]")
    assert len(result.stdout) < 200


def test_large_continuous_output_is_drained_without_deadlock_or_growth() -> None:
    script = (
        "import sys\n"
        "chunk = b'B' * 65536\n"
        "for _ in range(160):\n"  # 10 MiB on each pipe, far above the 64 KiB pipe buffer
        "    sys.stdout.buffer.write(chunk)\n"
        "    sys.stderr.buffer.write(chunk)\n"
        "sys.stdout.buffer.flush(); sys.stderr.buffer.flush()\n"
    )
    result = run_command([sys.executable, "-c", script], timeout=20, max_output_chars=500)
    assert result.exit_code == 0, result.stderr
    assert result.timed_out is False
    assert result.stdout.startswith("B" * 500)
    assert result.stderr.startswith("B" * 500)
    assert result.stdout.endswith("…[truncated]")
    assert result.stderr.endswith("…[truncated]")
    assert len(result.stdout) < 600
    assert len(result.stderr) < 600


def test_negative_output_cap_is_rejected() -> None:
    with pytest.raises(ValueError):
        run_command([sys.executable, "-c", "pass"], timeout=1, max_output_chars=-1)
    result = run_command([sys.executable, "-c", "print('ok')"], timeout=10, max_output_chars=0)
    assert result.exit_code == 0
    assert result.stdout == "…[truncated]"
