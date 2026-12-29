"""Report model, HTML escaping and PDF renderer tests (docs/PLAN.md §9)."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from appsec_platform.findings.aliases import load_rule_aliases
from appsec_platform.findings.owasp import load_owasp_map
from appsec_platform.findings.redact import load_redactor
from appsec_platform.reports.html import render_html
from appsec_platform.reports.model import ReportContext
from appsec_platform.reports.pdf import render_pdf
from appsec_platform.reports.service import build_report_context

ROOT = Path(__file__).resolve().parents[2]
DUPLICATE_FIXTURE = ROOT / "tests/fixtures/dedup/duplicate_findings.json"
HOSTILE_FIXTURE = ROOT / "tests/fixtures/reports/hostile_findings.json"
TEMPLATES = ROOT / "src/appsec_platform/reports/templates"
ALIASES = load_rule_aliases(ROOT / "tests/fixtures/dedup/aliases.yaml")
OWASP_MAP = load_owasp_map(ROOT / "policy/owasp_map.yaml")
REDACTOR = load_redactor(ROOT / "config/redaction.yaml")

JOB_ID = "01900000-0000-7000-8000-000000000900"
RUN_MAIN = "01900000-0000-7000-8000-000000000901"
RUN_BOLA = "01900000-0000-7000-8000-000000000902"
RUN_SEMGREP = "01900000-0000-7000-8000-000000000903"

ALLOWED_TAGS = {
    "a",
    "article",
    "body",
    "code",
    "dd",
    "dl",
    "dt",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "head",
    "header",
    "html",
    "li",
    "meta",
    "p",
    "pre",
    "section",
    "span",
    "strong",
    "style",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "title",
    "tr",
    "ul",
}
ALLOWED_ATTRS = {"charset", "class", "content", "href", "http-equiv", "id", "lang", "name", "rel"}


# ------------------------------------------------------------------- canary


class _CanaryHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        type(self).hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html>canary</html>")

    def log_message(self, format: str, *args: Any) -> None:
        return


@contextmanager
def _canary_server() -> Iterator[tuple[str, list[str]]]:
    _CanaryHandler.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CanaryHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", _CanaryHandler.hits
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ----------------------------------------------------------------- fixtures


def _make_run(
    *,
    run_id: str,
    scanner: str,
    status: str = "completed",
    exit_code: int | None = 0,
    reason: str | None = "ok",
    tool_version: str | None = "1.0.0",
    image_ref: str | None = "example/scanner@sha256:" + "a" * 64,
    started_at: str | None = "2026-12-28T00:00:01Z",
    finished_at: str | None = "2026-12-28T00:00:02Z",
    profile: str = "default",
) -> dict[str, Any]:
    return {
        "id": run_id,
        "job_id": JOB_ID,
        "scanner": scanner,
        "profile": profile,
        "status": status,
        "exit_code": exit_code,
        "reason": reason,
        "tool_version": tool_version,
        "image_ref": image_ref,
        "started_at": started_at,
        "finished_at": finished_at,
    }


def _make_check(
    *,
    check_id: str,
    check_key: str,
    status: str,
    reason: str | None,
    run_id: str | None,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "job_id": JOB_ID,
        "run_id": run_id,
        "check_key": check_key,
        "status": status,
        "reason": reason,
    }


def _make_job(
    *,
    status: str = "completed",
    finished_at: str | None = "2026-12-28T00:00:09Z",
    target_id: str = "lab-juice-shop",
) -> dict[str, Any]:
    return {
        "id": JOB_ID,
        "target_id": target_id,
        "scanners": ["bola", "semgrep", "zap"],
        "upload_id": None,
        "status": status,
        "idempotency_key": None,
        "created_at": "2026-12-28T00:00:00Z",
        "started_at": "2026-12-28T00:00:01Z",
        "finished_at": finished_at,
        "cancelled_at": None,
    }


def _findings(name: str) -> list[dict[str, Any]]:
    loaded = json.loads((ROOT / "tests/fixtures" / name).read_text(encoding="utf-8"))
    assert isinstance(loaded, list)
    return loaded


def _hostile_findings(canary_base: str) -> list[dict[str, Any]]:
    loaded = _findings("reports/hostile_findings.json")
    return json.loads(json.dumps(loaded).replace("CANARY_BASE", canary_base))


def _context(
    *,
    findings: list[dict[str, Any]] | None = None,
    runs: list[dict[str, Any]] | None = None,
    checks: list[dict[str, Any]] | None = None,
    audit_events: list[dict[str, Any]] | None = None,
    job: dict[str, Any] | None = None,
) -> ReportContext:
    return build_report_context(
        job=job or _make_job(),
        runs=runs if runs is not None else [],
        checks=checks if checks is not None else [],
        findings=findings if findings is not None else [],
        audit_events=audit_events if audit_events is not None else [],
        aliases=ALIASES,
        owasp_map=OWASP_MAP,
        redactor=REDACTOR,
        generated_at="2026-12-28T00:00:10Z",
    )


def _mixed_runs_checks() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    runs = [
        _make_run(run_id=RUN_MAIN, scanner="zap", exit_code=2, reason="2 finding(s)"),
        _make_run(
            run_id=RUN_BOLA,
            scanner="bola",
            status="not_assessed",
            exit_code=None,
            reason="bola_user_config_missing: owner env not set",
            tool_version="3.12.16",
            finished_at="2026-12-28T00:00:05Z",
        ),
        _make_run(
            run_id=RUN_SEMGREP,
            scanner="semgrep",
            status="error",
            exit_code=124,
            reason="timeout",
            finished_at="2026-12-28T00:00:06Z",
        ),
    ]
    checks = [
        _make_check(
            check_id="01900000-0000-7000-8000-000000000911",
            check_key="zap:baseline-passive",
            status="FAIL",
            reason="2 finding(s)",
            run_id=RUN_MAIN,
        ),
        _make_check(
            check_id="01900000-0000-7000-8000-000000000912",
            check_key="trivy:default",
            status="PASS",
            reason="no vulnerable packages found",
            run_id=None,
        ),
        _make_check(
            check_id="01900000-0000-7000-8000-000000000913",
            check_key="bola:crapi-bola",
            status="NOT_ASSESSED",
            reason="bola_user_config_missing: owner env not set",
            run_id=RUN_BOLA,
        ),
        _make_check(
            check_id="01900000-0000-7000-8000-000000000914",
            check_key="semgrep:default",
            status="ERROR",
            reason="timeout",
            run_id=RUN_SEMGREP,
        ),
    ]
    return runs, checks


def _mixed_checks_context() -> ReportContext:
    runs, checks = _mixed_runs_checks()
    return _context(runs=runs, checks=checks)


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str, str | None]] = []
        self.data: list[str] = []
        self.style_data: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        for key, value in attrs:
            self.attrs.append((tag, key, value))
        if tag == "style":
            self._in_style = True

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self._in_style = False

    def handle_endtag(self, tag: str) -> None:
        if tag == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        self.data.append(data)
        if self._in_style:
            self.style_data.append(data)


def _parse(html: str) -> _Collector:
    collector = _Collector()
    collector.feed(html)
    collector.close()
    return collector


def _section(html: str, section_id: str) -> str:
    pattern = re.compile(rf'<section id="{re.escape(section_id)}">.*?</section>', re.DOTALL)
    match = pattern.search(html)
    assert match is not None, f"missing section {section_id}"
    return match.group(0)


def _flowable_text(flowable: Any) -> str:
    from reportlab.platypus import Table  # type: ignore[import-untyped]

    if isinstance(flowable, Table):
        return "\n".join(_flowable_text(cell) for row in flowable._cellvalues for cell in row)
    if isinstance(getattr(flowable, "text", None), str):
        return str(flowable.text)
    lines = getattr(flowable, "lines", None)
    if isinstance(lines, list):
        return "\n".join(str(line) for line in lines)
    return ""


def _story_text(context: ReportContext) -> str:
    from appsec_platform.reports.pdf import _build_story

    return "\n".join(_flowable_text(flowable) for flowable in _build_story(context))


# -------------------------------------------------------------- HTML report


def test_html_report_escapes_hostile_content_and_never_fetches_canary() -> None:
    with _canary_server() as (base, hits):
        findings = _hostile_findings(base)
        hostile_reason = "<script>fetch('" + base + "/reason')</script>"
        run = _make_run(
            run_id="01900000-0000-7000-8000-0000000000a3",
            scanner="zap",
            status="error",
            exit_code=1,
            reason=hostile_reason,
            tool_version="2.17.1",
        )
        check = _make_check(
            check_id="01900000-0000-7000-8000-0000000000c3",
            check_key="zap:hostile",
            status="ERROR",
            reason=hostile_reason,
            run_id=run["id"],
        )
        context = _context(
            findings=findings,
            runs=[run],
            checks=[check],
            audit_events=[
                {
                    "event_type": "job.rejected",
                    "decision": "deny",
                    "reason": hostile_reason,
                }
            ],
        )
        html = render_html(context)
        assert hits == [], f"renderer fetched canary URLs: {hits}"

    lowered = html.lower()
    # No raw dangerous tags appear; everything derived from tool/target data is
    # escaped as text.
    for raw in ("<script", "<iframe", "<svg", "<img", "<object", "<embed", "<link", "<form"):
        assert raw not in lowered
    assert "&lt;script&gt;" in html
    assert "&lt;iframe" in html
    assert "&lt;svg" in html

    parsed = _parse(html)
    assert set(parsed.tags) <= ALLOWED_TAGS
    for tag, key, value in parsed.attrs:
        key_lower = key.lower()
        assert key_lower in ALLOWED_ATTRS, f"unexpected attribute {key_lower} on {tag}"
        assert not key_lower.startswith("on"), f"event handler attribute on {tag}: {key}"
        if tag == "a":
            assert key_lower in {"href", "rel"}
            if key_lower == "href":
                assert value is not None and value.startswith(("http://", "https://"))
        if key_lower == "content" and tag == "meta":
            assert value is not None
    text = "".join(parsed.data)
    # Template syntax inside tool data is rendered literally, never evaluated.
    assert "{{7*7}}" in text
    assert "49" not in text
    style = "".join(parsed.style_data).lower()
    assert "url(" not in style
    assert "@import" not in style
    assert "http://" not in style and "https://" not in style
    # Only validated http(s) references are emitted; javascript:/data: URLs
    # survive only as escaped text in the hostile remediation string.
    assert 'href="javascript:' not in lowered
    assert "data:text/html" not in lowered
    assert "&lt;a href=&#34;javascript:alert(1)&#34;&gt;fix&lt;/a&gt;" in html
    hrefs = [value for tag, key, value in parsed.attrs if tag == "a" and key == "href"]
    assert hrefs == [
        base + "/ref",
        "https://example.invalid/ok",
    ]


def test_html_report_includes_csp_meta_and_no_remote_assets() -> None:
    html = render_html(_context())
    parsed = _parse(html)
    meta = {(k.lower(), v.lower()) for tag, k, v in parsed.attrs if tag == "meta" and v}
    assert ("http-equiv", "content-security-policy") in meta
    csp = [
        v
        for tag, k, v in parsed.attrs
        if tag == "meta" and k.lower() == "http-equiv" and v is not None
    ]
    assert csp == ["Content-Security-Policy"]
    contents = [v for tag, k, v in parsed.attrs if tag == "meta" and k.lower() == "content"]
    assert "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'" in contents
    assert ("name", "referrer") in meta
    assert ("content", "no-referrer") in meta
    assert {"script", "iframe", "svg", "img", "link", "object", "embed"}.isdisjoint(parsed.tags)


def test_templates_never_use_safe_filter_or_embedded_scripts() -> None:
    for template in sorted(TEMPLATES.rglob("*")):
        if not template.is_file():
            continue
        source = template.read_text(encoding="utf-8")
        assert "|safe" not in source
        assert "| safe" not in source
        lowered = source.lower()
        for raw in ("<script", "<iframe", "<svg", "<img", "<object", "<embed", "<link"):
            assert raw not in lowered
        assert "http://" not in lowered
        assert "https://" not in lowered
        assert "url(" not in lowered


def test_html_report_renders_every_error_and_not_assessed_check() -> None:
    context = _mixed_checks_context()
    expected = [
        ("bola:crapi-bola", "NOT_ASSESSED", "2026-12-28T00:00:05Z"),
        ("semgrep:default", "ERROR", "2026-12-28T00:00:06Z"),
    ]
    assert [(c.check_key, c.status, c.timestamp) for c in context.not_run] == expected
    assert context.not_run[0].reason == "bola_user_config_missing: owner env not set"
    assert context.not_run[1].reason == "timeout"

    html = render_html(context)
    section = _section(html, "tests-not-run")
    text = "".join(_parse(section).data)
    assert "Tests that did not run" in text
    for check in context.not_run:
        assert check.check_key in text
        assert check.status in text
        assert check.reason is not None and check.reason in text
        assert check.timestamp is not None and check.timestamp in text
    # PASS/FAIL checks are not in the not-run section, though they are in Checks.
    assert "zap:baseline-passive" not in text
    assert "trivy:default" not in text
    checks_text = "".join(_parse(_section(html, "checks")).data)
    for key in ("zap:baseline-passive", "trivy:default"):
        assert key in checks_text
    assert {c.check_key for c in context.checks} == {
        "zap:baseline-passive",
        "trivy:default",
        "bola:crapi-bola",
        "semgrep:default",
    }


def test_not_run_timestamp_falls_back_to_job_and_handles_empty_state() -> None:
    job = _make_job(finished_at="2026-12-28T00:00:09Z")
    checks = [
        _make_check(
            check_id="01900000-0000-7000-8000-000000000921",
            check_key="trivy:default",
            status="NOT_ASSESSED",
            reason="missing_trivy_db",
            run_id=None,
        )
    ]
    context = _context(job=job, checks=checks)
    assert len(context.not_run) == 1
    assert context.not_run[0].timestamp == "2026-12-28T00:00:09Z"
    assert context.not_run[0].exit_code is None
    assert "missing_trivy_db" in render_html(context)

    clean = _context(
        checks=[
            _make_check(
                check_id="01900000-0000-7000-8000-000000000922",
                check_key="trivy:default",
                status="PASS",
                reason="no vulnerable packages found",
                run_id=None,
            )
        ]
    )
    assert clean.not_run == ()
    clean_text = "".join(_parse(_section(render_html(clean), "tests-not-run")).data)
    assert "All configured checks ran; none reported ERROR or NOT_ASSESSED." in clean_text


def test_html_report_summarises_dedup_owasp_and_scope_audit() -> None:
    findings = _findings("dedup/duplicate_findings.json") + [
        {
            **_findings("dedup/duplicate_findings.json")[0],
            "id": "01900000-0000-7000-8000-0000000000b9",
            "fingerprint": "9" * 64,
            "title": "Unmapped lab note",
            "severity": "low",
            "cwe": [],
            "sources": [
                {
                    "tool": "nuclei",
                    "tool_version": "3.11.1",
                    "rule_id": "lab-fixture-ok",
                    "scan_run_id": RUN_MAIN,
                    "finding_id": "01900000-0000-7000-8000-0000000000b9",
                }
            ],
        }
    ]
    context = _context(
        findings=findings,
        audit_events=[
            {"event_type": "job.created", "decision": "allow", "reason": None},
            {"event_type": "job.created", "decision": "allow", "reason": None},
            {"event_type": "scan.result", "decision": "allow", "reason": "2 finding(s)"},
            {"event_type": "authz.denied", "decision": "deny", "reason": "insufficient_scope"},
            {"event_type": "report.requested", "decision": "allow", "reason": None},
        ],
    )
    assert context.raw_finding_count == 3
    assert len(context.findings) == 2
    assert context.unmapped_count == 1
    severity = dict(context.severity_counts)
    assert severity["high"] == 1
    assert severity["low"] == 1
    assert [(o.framework, o.id, o.name, o.count) for o in context.owasp_counts] == [
        ("owasp-top10-2025", "A05", "Injection", 1)
    ]
    assert [(a.event_type, a.decision, a.reason, a.count) for a in context.scope_summary] == [
        ("authz.denied", "deny", "insufficient_scope", 1),
        ("job.created", "allow", "", 2),
        ("scan.result", "allow", "2 finding(s)", 1),
    ]

    html = render_html(context)
    text = "".join(_parse(html).data)
    assert "Findings: 2 deduplicated" in text
    assert "raw rows: 3" in text
    assert "Unmapped to an OWASP category: 1" in text
    assert "Cross-site scripting" in text
    assert "OWASP: Unmapped" in text
    assert "owasp-top10-2025" in text and "Injection" in text
    assert "job.created" in text
    assert "report.requested" not in text
    # Both sources of the merged finding are listed.
    assert "cross-site-scripting" in text and "xss-reflected" in text


def test_report_service_redacts_secrets_before_rendering() -> None:
    email = "canary.person@example.com"
    bearer = "CANARYBEARERTOKEN123456"
    password = "CanaryPassw0rd!42"
    row = _findings("dedup/duplicate_findings.json")[0]
    row = json.loads(json.dumps(row))
    row["title"] = f"Leak {email}"
    row["description"] = f"Authorization: Bearer {bearer}"
    row["evidence"] = {
        "request_redacted": f"Cookie: session={password}",
        "notes": f"password={password} user {email}",
    }
    row["remediation"] = f"Contact {email}"
    row["references"] = [f"https://example.invalid/?user={email}"]
    context = _context(findings=[row])
    finding = context.findings[0]
    assert finding.title == "Leak [REDACTED_EMAIL]"
    assert bearer not in finding.description
    assert "[REDACTED]" in finding.description
    for value in (
        finding.description,
        finding.remediation or "",
        finding.references[0] if finding.references else "",
        *[item.text for item in finding.evidence],
    ):
        assert email not in value
        assert bearer not in value
        assert password not in value
    html = render_html(context)
    for secret in (email, bearer, password):
        assert secret not in html


# --------------------------------------------------------------- PDF report


def test_pdf_report_is_valid_and_has_no_active_content_or_network_fetch() -> None:
    with _canary_server() as (base, hits):
        findings = _hostile_findings(base)
        runs, checks = _mixed_runs_checks()
        context = _context(
            findings=findings,
            runs=runs,
            checks=checks,
            audit_events=[
                {"event_type": "job.created", "decision": "allow", "reason": "ok"},
                {
                    "event_type": "authz.denied",
                    "decision": "deny",
                    "reason": "<script>alert('audit')</script>",
                },
            ],
        )
        data = render_pdf(context)
        assert hits == [], f"PDF renderer fetched canary URLs: {hits}"

    assert data.startswith(b"%PDF-1.")
    assert b"%%EOF" in data
    for marker in (
        b"/JavaScript",
        b"/JS",
        b"/OpenAction",
        b"/OpenActions",
        b"/Launch",
        b"/URI",
        b"/Annots",
        b"/AcroForm",
        b"/EmbeddedFile",
        b"/RichMedia",
        b"/XFA",
        b"/Movie",
        b"/Sound",
        b"/GoToR",
        b"/SubmitForm",
    ):
        assert marker not in data, f"unexpected PDF active-content marker {marker!r}"
    # Hostile strings are present only as literal text, never interpreted.
    assert b"hostile-rule" in data
    assert b"Tests that did not run" in data
    assert b"bola_user_config_missing" in data
    assert b"semgrep:default" in data
    assert b"Lab targets are deliberately vulnerable local OWASP Juice Shop" in data
    assert base.encode() in data  # URL text only; zero requests were made


def test_pdf_report_lists_clean_state_and_dedup_summary() -> None:
    clean = _context(
        findings=_findings("dedup/duplicate_findings.json"),
        checks=[
            _make_check(
                check_id="01900000-0000-7000-8000-000000000931",
                check_key="trivy:default",
                status="PASS",
                reason="no vulnerable packages found",
                run_id=None,
            )
        ],
    )
    data = render_pdf(clean)
    assert data.startswith(b"%PDF-")
    story_text = _story_text(clean)
    assert "All configured checks ran; none reported ERROR or NOT_ASSESSED." in story_text
    assert "Findings: 1 deduplicated (raw rows: 2)." in story_text
    assert "Cross-site scripting" in story_text
    assert "OWASP: Unmapped" not in story_text


def test_pdf_report_escapes_paragraph_markup_but_keeps_evidence_text_plain() -> None:
    with _canary_server() as (base, _hits):
        context = _context(findings=_hostile_findings(base))
    data = render_pdf(context)
    assert data.startswith(b"%PDF-")
    # Evidence Preformatted is literal text; the PDF must not contain link or
    # action annotations even though the text includes URL-looking strings.
    assert b"/URI" not in data
    assert b"/Annots" not in data
    # Paragraph content is XML/HTML-escaped before ReportLab sees it.
    from reportlab.platypus import Paragraph  # type: ignore[import-untyped]

    from appsec_platform.reports.pdf import _build_story

    story = _build_story(context)
    story_text = _story_text(context)
    assert "&lt;script&gt;" in story_text
    assert "&lt;/script&gt;" in story_text
    assert "<script>alert" not in story_text
    assert any(
        "&lt;script&gt;" in _flowable_text(flowable)
        for flowable in story
        if isinstance(flowable, Paragraph)
    )
