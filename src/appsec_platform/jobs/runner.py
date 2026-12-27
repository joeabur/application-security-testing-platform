"""Shell-free subprocess runner with timeout and cancellation support."""

from __future__ import annotations

import contextlib
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int | None
    timed_out: bool
    cancelled: bool
    stdout: str
    stderr: str


def run_command(
    argv: Sequence[str],
    *,
    timeout: float,
    cancel_check: Callable[[], bool] | None = None,
    cancel_hook: Callable[[], None] | None = None,
    poll_interval: float = 0.2,
    max_output_chars: int = 200_000,
) -> ProcessResult:
    """Run ``argv`` directly (no shell) and return its result.

    ``argv`` is a list of arguments; nothing is ever interpreted by a shell.
    On timeout the process is terminated, then killed if it does not exit.
    On cancellation ``cancel_hook`` is called (used to remove the scanner
    container) before terminating the local ``docker run`` client.
    """
    if isinstance(argv, str) or not argv:
        raise TypeError("argv must be a non-empty sequence of strings, never a string")
    if any(not isinstance(arg, str) for arg in argv):
        raise TypeError("argv entries must be strings")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    process = subprocess.Popen(  # noqa: S603 - argv list, shell=False (default)
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        shell=False,
    )
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel_check is not None and cancel_check():
                _stop_process(process, cancel_hook)
                out, err = _collect(process)
                return ProcessResult(
                    None, False, True, _cap(out, max_output_chars), _cap(err, max_output_chars)
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop_process(process, cancel_hook)
                out, err = _collect(process)
                return ProcessResult(
                    None, True, False, _cap(out, max_output_chars), _cap(err, max_output_chars)
                )
            try:
                out, err = process.communicate(timeout=min(poll_interval, remaining))
                return ProcessResult(
                    process.returncode,
                    False,
                    False,
                    _cap(out, max_output_chars),
                    _cap(err, max_output_chars),
                )
            except subprocess.TimeoutExpired:
                continue
    except BaseException:
        _stop_process(process, cancel_hook)
        raise


def _stop_process(process: subprocess.Popen[str], cancel_hook: Callable[[], None] | None) -> None:
    if cancel_hook is not None:
        # Best-effort container cleanup; the client is still terminated below.
        with contextlib.suppress(Exception):
            cancel_hook()
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def _collect(process: subprocess.Popen[str]) -> tuple[str, str]:
    try:
        out, err = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        out, err = process.communicate(timeout=5)
    return out or "", err or ""


def _cap(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + "\n…[truncated]"
