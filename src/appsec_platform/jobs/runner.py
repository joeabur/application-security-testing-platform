"""Shell-free subprocess runner with timeout and cancellation support."""

from __future__ import annotations

import codecs
import contextlib
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import IO


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int | None
    timed_out: bool
    cancelled: bool
    stdout: str
    stderr: str


class _BoundedOutput:
    """Continuously drains a pipe while retaining at most ``limit`` characters."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._parts: list[str] = []
        self._length = 0
        self._truncated = False
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def feed(self, data: bytes) -> None:
        self._append(self._decoder.decode(data))

    def finish(self) -> str:
        self._append(self._decoder.decode(b"", final=True))
        text = "".join(self._parts)
        if not self._truncated:
            return text
        return f"{text}\n…[truncated]" if text else "…[truncated]"

    def _append(self, text: str) -> None:
        if not text:
            return
        if self._length >= self._limit:
            self._truncated = True
            return
        remaining = self._limit - self._length
        if len(text) > remaining:
            self._parts.append(text[:remaining])
            self._length = self._limit
            self._truncated = True
        else:
            self._parts.append(text)
            self._length += len(text)


def _drain(stream: IO[bytes], collector: _BoundedOutput) -> None:
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            collector.feed(chunk)
    except (OSError, ValueError):
        pass


def _start_reader(stream: IO[bytes] | None, collector: _BoundedOutput) -> threading.Thread | None:
    if stream is None:
        return None
    thread = threading.Thread(target=_drain, args=(stream, collector), daemon=True)
    thread.start()
    return thread


def _join_readers(
    process: subprocess.Popen[bytes], threads: Sequence[threading.Thread | None]
) -> None:
    for thread in threads:
        if thread is None:
            continue
        thread.join(timeout=5)
        if thread.is_alive():
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    with contextlib.suppress(Exception):
                        stream.close()
            thread.join(timeout=1)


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

    stdout/stderr are drained continuously by reader threads and only the first
    ``max_output_chars`` characters are kept in memory; the rest is discarded.
    """
    if isinstance(argv, str) or not argv:
        raise TypeError("argv must be a non-empty sequence of strings, never a string")
    if any(not isinstance(arg, str) for arg in argv):
        raise TypeError("argv entries must be strings")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if max_output_chars < 0:
        raise ValueError("max_output_chars must not be negative")

    process = subprocess.Popen(  # noqa: S603 - argv list, shell=False (default)
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    out = _BoundedOutput(max_output_chars)
    err = _BoundedOutput(max_output_chars)
    readers = (_start_reader(process.stdout, out), _start_reader(process.stderr, err))
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel_check is not None and cancel_check():
                _stop_process(process, cancel_hook)
                _join_readers(process, readers)
                return ProcessResult(None, False, True, out.finish(), err.finish())
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop_process(process, cancel_hook)
                _join_readers(process, readers)
                return ProcessResult(None, True, False, out.finish(), err.finish())
            try:
                process.wait(timeout=min(poll_interval, remaining))
                _join_readers(process, readers)
                return ProcessResult(process.returncode, False, False, out.finish(), err.finish())
            except subprocess.TimeoutExpired:
                continue
    except BaseException:
        _stop_process(process, cancel_hook)
        _join_readers(process, readers)
        raise


def _stop_process(process: subprocess.Popen[bytes], cancel_hook: Callable[[], None] | None) -> None:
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
