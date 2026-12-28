"""PDF report renderer: pure-Python ReportLab layout over the same report model.

No browser or HTML-to-PDF engine is invoked and no URL, font or image is ever
fetched; every dynamic string is escaped before entering Paragraph markup and
evidence is drawn with Preformatted as plain text.
"""

from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors  # type: ignore[import-untyped]
from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
from reportlab.lib.styles import ParagraphStyle  # type: ignore[import-untyped]
from reportlab.lib.units import mm  # type: ignore[import-untyped]
from reportlab.platypus import (  # type: ignore[import-untyped]
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from appsec_platform.reports.model import ReportContext

_PAGE_WIDTH, _PAGE_HEIGHT = A4
_MARGIN = 16 * mm
_USABLE_WIDTH = _PAGE_WIDTH - 2 * _MARGIN

_STYLES: dict[str, ParagraphStyle] = {
    "Title": ParagraphStyle(
        "ReportTitle", fontName="Helvetica-Bold", fontSize=18, leading=22, spaceAfter=2
    ),
    "Meta": ParagraphStyle(
        "ReportMeta",
        fontName="Helvetica",
        fontSize=9,
        leading=11,
        textColor=colors.HexColor("#57606a"),
    ),
    "H2": ParagraphStyle(
        "ReportH2",
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=16,
        spaceBefore=14,
        spaceAfter=4,
        textColor=colors.HexColor("#1f2328"),
    ),
    "H3": ParagraphStyle(
        "ReportH3",
        fontName="Helvetica-Bold",
        fontSize=10.5,
        leading=13,
        spaceBefore=6,
        spaceAfter=2,
    ),
    "H4": ParagraphStyle(
        "ReportH4",
        fontName="Helvetica-Bold",
        fontSize=8.8,
        leading=11,
        spaceBefore=5,
        spaceAfter=1,
        textColor=colors.HexColor("#57606a"),
    ),
    "Body": ParagraphStyle(
        "ReportBody", fontName="Helvetica", fontSize=9, leading=12, spaceAfter=3
    ),
    "Cell": ParagraphStyle("ReportCell", fontName="Helvetica", fontSize=8, leading=10),
    "CellHead": ParagraphStyle("ReportCellHead", fontName="Helvetica-Bold", fontSize=8, leading=10),
    "Code": ParagraphStyle(
        "ReportCode",
        fontName="Courier",
        fontSize=7.2,
        leading=9,
        leftIndent=3,
        backColor=colors.HexColor("#f6f8fa"),
        borderColor=colors.HexColor("#d0d7de"),
        borderWidth=0.5,
        borderPadding=4,
        spaceBefore=2,
        spaceAfter=5,
    ),
}


def _para(text: str, style: ParagraphStyle) -> Paragraph:
    safe = escape(text).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _wrap_code(text: str, width: int = 104) -> str:
    lines: list[str] = []
    for line in text.splitlines() or [""]:
        if len(line) <= width:
            lines.append(line)
        else:
            lines.extend(line[start : start + width] for start in range(0, len(line), width))
    return "\n".join(lines)


def _table(rows: list[list[str]], ratios: list[float]) -> Table:
    data = [
        [
            _para(str(cell), _STYLES["CellHead"] if row_index == 0 else _STYLES["Cell"])
            for cell in row
        ]
        for row_index, row in enumerate(rows)
    ]
    table = Table(data, colWidths=[_USABLE_WIDTH * ratio for ratio in ratios], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d0d7de")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f6f8fa")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _footer(canvas: Any, doc: Any, job_id: str) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#57606a"))
    canvas.drawString(_MARGIN, 9 * mm, f"application-security-testing-platform - report {job_id}")
    canvas.drawRightString(_PAGE_WIDTH - _MARGIN, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _finding_flowables(finding: Any) -> list[Any]:
    flowables: list[Any] = [_para(finding.title, _STYLES["H3"])]
    badges = [f"Severity: {finding.severity}", f"Confidence: {finding.confidence}"]
    if finding.cwe:
        badges.append("CWE: " + ", ".join(f"CWE-{cwe}" for cwe in finding.cwe))
    if finding.owasp:
        badges.extend(f"{item['framework']} {item['id']} {item['name']}" for item in finding.owasp)
    else:
        badges.append("OWASP: Unmapped")
    flowables.append(_para(" | ".join(badges), _STYLES["Body"]))
    flowables.append(_para(finding.description, _STYLES["Body"]))
    flowables.append(
        _table(
            [
                ["Field", "Value"],
                ["Target", finding.target_id],
                ["Location", f"{finding.location_kind}: {finding.location_text}"],
                ["Finding ID", finding.id],
                ["Fingerprint", finding.fingerprint],
            ],
            [0.18, 0.82],
        )
    )
    if finding.evidence:
        flowables.append(_para("Evidence (redacted)", _STYLES["H4"]))
        for item in finding.evidence:
            flowables.append(_para(item.label, _STYLES["H4"]))
            flowables.append(Preformatted(_wrap_code(item.text), _STYLES["Code"]))
    if finding.remediation:
        flowables.append(_para("Remediation", _STYLES["H4"]))
        flowables.append(_para(finding.remediation, _STYLES["Body"]))
    if finding.references:
        flowables.append(_para("References", _STYLES["H4"]))
        for reference in finding.references:
            flowables.append(_para(f"- {reference}", _STYLES["Body"]))
    flowables.append(_para("Sources", _STYLES["H4"]))
    rows = [["Tool", "Version", "Rule", "Scan run"]]
    rows.extend(
        [source.tool, source.tool_version, source.rule_id, source.scan_run_id]
        for source in finding.sources
    )
    flowables.append(_table(rows, [0.16, 0.14, 0.30, 0.40]))
    return flowables


def _build_story(context: ReportContext) -> list[Any]:
    story: list[Any] = [
        _para("Application Security Scan Report", _STYLES["Title"]),
        _para(f"Generated {context.generated_at}", _STYLES["Meta"]),
        Spacer(1, 6),
        _table(
            [
                ["Field", "Value"],
                ["Job ID", context.job_id],
                ["Target", context.target_id],
                ["Job status", context.job_status],
                ["Scanners", ", ".join(context.scanners)],
                ["Created", context.job_created_at or "unknown"],
                ["Started", context.job_started_at or "unknown"],
                ["Finished", context.job_finished_at or "unknown"],
            ],
            [0.18, 0.82],
        ),
        _para("Summary", _STYLES["H2"]),
        _para(
            f"Findings: {len(context.findings)} deduplicated (raw rows: "
            f"{context.raw_finding_count}). Unmapped to an OWASP category: "
            f"{context.unmapped_count}.",
            _STYLES["Body"],
        ),
        _para("By severity", _STYLES["H3"]),
        _table(
            [
                ["Severity", "Findings"],
                *[[name, str(count)] for name, count in context.severity_counts],
            ],
            [0.65, 0.35],
        ),
        _para("By OWASP category", _STYLES["H3"]),
    ]
    if context.owasp_counts:
        story.append(
            _table(
                [
                    ["Framework", "Category", "Name", "Findings"],
                    *[
                        [item.framework, item.id, item.name, str(item.count)]
                        for item in context.owasp_counts
                    ],
                ],
                [0.28, 0.14, 0.42, 0.16],
            )
        )
    else:
        story.append(_para("No findings are mapped to an OWASP category.", _STYLES["Body"]))

    story.append(_para("Tests that did not run", _STYLES["H2"]))
    if context.not_run:
        story.append(
            _para(
                "Every ERROR and NOT_ASSESSED check is listed here. These checks did not pass.",
                _STYLES["Body"],
            )
        )
        story.append(
            _table(
                [
                    ["Check", "Status", "Reason", "Timestamp", "Exit"],
                    *[
                        [
                            check.check_key,
                            check.status,
                            check.reason or "unknown",
                            check.timestamp or "unknown",
                            str(check.exit_code) if check.exit_code is not None else "-",
                        ]
                        for check in context.not_run
                    ],
                ],
                [0.22, 0.14, 0.32, 0.22, 0.10],
            )
        )
    else:
        story.append(
            _para(
                "All configured checks ran; none reported ERROR or NOT_ASSESSED.", _STYLES["Body"]
            )
        )

    story.append(_para("Findings", _STYLES["H2"]))
    if context.findings:
        for finding in context.findings:
            story.extend(_finding_flowables(finding))
            story.append(Spacer(1, 6))
    else:
        story.append(_para("No findings were recorded for this job.", _STYLES["Body"]))

    story.append(_para("Checks", _STYLES["H2"]))
    if context.checks:
        story.append(
            _table(
                [
                    ["Check", "Scanner", "Status", "Reason", "Exit", "Timestamp"],
                    *[
                        [
                            check.check_key,
                            check.scanner or "-",
                            check.status,
                            check.reason or "unknown",
                            str(check.exit_code) if check.exit_code is not None else "-",
                            check.timestamp or "unknown",
                        ]
                        for check in context.checks
                    ],
                ],
                [0.21, 0.11, 0.12, 0.23, 0.08, 0.25],
            )
        )
    else:
        story.append(_para("No checks were recorded for this job.", _STYLES["Body"]))

    story.append(_para("Scope and job audit summary", _STYLES["H2"]))
    story.append(
        _para(
            "Counts from the platform's hash-chained audit log for this job.",
            _STYLES["Body"],
        )
    )
    if context.scope_summary:
        story.append(
            _table(
                [
                    ["Event", "Decision", "Reason", "Count"],
                    *[
                        [item.event_type, item.decision or "-", item.reason or "-", str(item.count)]
                        for item in context.scope_summary
                    ],
                ],
                [0.36, 0.14, 0.36, 0.14],
            )
        )
    else:
        story.append(_para("No audit events were found for this job.", _STYLES["Body"]))

    story.append(_para("Tool versions and pinned images", _STYLES["H2"]))
    if context.runs:
        story.append(
            _table(
                [
                    [
                        "Scanner",
                        "Profile",
                        "Status",
                        "Exit",
                        "Reason",
                        "Tool version",
                        "Image / digest",
                    ],
                    *[
                        [
                            run.scanner,
                            run.profile,
                            run.status,
                            str(run.exit_code) if run.exit_code is not None else "-",
                            run.reason or "-",
                            run.tool_version or "-",
                            run.image_ref or "-",
                        ]
                        for run in context.runs
                    ],
                ],
                [0.10, 0.12, 0.11, 0.07, 0.19, 0.10, 0.31],
            )
        )
    else:
        story.append(_para("No scanner runs were recorded for this job.", _STYLES["Body"]))

    story.append(_para("Limitations", _STYLES["H2"]))
    for item in context.limitations:
        story.append(_para(f"- {item}", _STYLES["Body"]))
    return story


def render_pdf(context: ReportContext) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=_MARGIN,
        rightMargin=_MARGIN,
        topMargin=_MARGIN,
        bottomMargin=16 * mm,
        title=f"Security scan report - {context.job_id}",
        author="application-security-testing-platform",
        subject=f"Target {context.target_id}",
        invariant=1,
        pageCompression=0,
    )

    def _on_page(canvas: Any, doc: Any) -> None:
        _footer(canvas, doc, context.job_id)

    doc.build(_build_story(context), onFirstPage=_on_page, onLaterPages=_on_page)
    return buffer.getvalue()


__all__ = ["render_pdf"]
