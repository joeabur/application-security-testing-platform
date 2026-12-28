"""Report models shared by the HTML and PDF renderers (docs/PLAN.md §9)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RunView:
    scanner: str
    profile: str
    status: str
    exit_code: int | None
    reason: str | None
    tool_version: str | None
    image_ref: str | None
    started_at: str | None
    finished_at: str | None


@dataclass(frozen=True)
class CheckView:
    check_key: str
    scanner: str
    status: str
    reason: str | None
    exit_code: int | None
    timestamp: str | None

    @property
    def did_not_run(self) -> bool:
        return self.status in ("ERROR", "NOT_ASSESSED")


@dataclass(frozen=True)
class OwaspCount:
    framework: str
    id: str
    name: str
    count: int


@dataclass(frozen=True)
class EvidenceView:
    label: str
    text: str


@dataclass(frozen=True)
class SourceView:
    tool: str
    tool_version: str
    rule_id: str
    scan_run_id: str


@dataclass(frozen=True)
class FindingView:
    id: str
    fingerprint: str
    title: str
    description: str
    severity: str
    confidence: str
    cwe: tuple[int, ...]
    owasp: tuple[dict[str, str], ...]
    target_id: str
    location_kind: str
    location_text: str
    evidence: tuple[EvidenceView, ...]
    remediation: str | None
    references: tuple[str, ...]
    sources: tuple[SourceView, ...]

    @property
    def mapped(self) -> bool:
        return bool(self.owasp)


@dataclass(frozen=True)
class AuditCount:
    event_type: str
    decision: str
    reason: str
    count: int


@dataclass(frozen=True)
class ReportContext:
    job_id: str
    target_id: str
    job_status: str
    scanners: tuple[str, ...]
    job_created_at: str | None
    job_started_at: str | None
    job_finished_at: str | None
    generated_at: str
    runs: tuple[RunView, ...]
    checks: tuple[CheckView, ...]
    not_run: tuple[CheckView, ...]
    findings: tuple[FindingView, ...]
    raw_finding_count: int
    severity_counts: tuple[tuple[str, int], ...]
    owasp_counts: tuple[OwaspCount, ...]
    unmapped_count: int
    scope_summary: tuple[AuditCount, ...]
    limitations: tuple[str, ...]


__all__ = [
    "AuditCount",
    "CheckView",
    "EvidenceView",
    "FindingView",
    "OwaspCount",
    "ReportContext",
    "RunView",
    "SourceView",
]
