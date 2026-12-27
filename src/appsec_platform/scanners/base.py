"""Shared scanner result types and invariants."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

RunStatus = Literal["pending", "running", "completed", "error", "not_assessed"]
CheckStatus = Literal["PASS", "FAIL", "ERROR", "NOT_ASSESSED"]


@dataclass(frozen=True)
class ScanOutcome:
    """Result of one scanner run.

    Invariants (enforced in ``__post_init__``):
    - ``completed`` runs have a check result of PASS or FAIL.
    - ``error`` runs have a check result of ERROR.
    - ``not_assessed`` runs have a check result of NOT_ASSESSED.
    - findings are only present on completed runs.
    """

    run_status: RunStatus
    check_status: CheckStatus
    reason: str
    exit_code: int | None
    findings: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        valid = (
            (self.run_status == "completed" and self.check_status in ("PASS", "FAIL"))
            or (self.run_status == "error" and self.check_status == "ERROR")
            or (self.run_status == "not_assessed" and self.check_status == "NOT_ASSESSED")
        )
        if not valid:
            raise ValueError(
                f"invalid outcome: run_status={self.run_status} check_status={self.check_status}"
            )
        if self.run_status != "completed" and self.findings:
            raise ValueError("findings are only allowed on completed runs")
        if self.check_status == "FAIL" and not self.findings:
            raise ValueError("FAIL requires at least one finding")
        if self.check_status == "PASS" and self.findings:
            raise ValueError("PASS must not carry findings")

    @classmethod
    def error(cls, reason: str, exit_code: int | None = None) -> ScanOutcome:
        return cls("error", "ERROR", reason, exit_code)

    @classmethod
    def not_assessed(cls, reason: str) -> ScanOutcome:
        return cls("not_assessed", "NOT_ASSESSED", reason, None)
