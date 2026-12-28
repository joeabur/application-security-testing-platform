"""HTML report renderer: Jinja2 with autoescaping, no ``|safe``, no remote assets."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from appsec_platform.reports.model import ReportContext

_TEMPLATE_DIR = Path(__file__).with_name("templates")
_ENV = Environment(
    loader=FileSystemLoader(_TEMPLATE_DIR),
    autoescape=select_autoescape(["html", "xml"], default_for_string=True),
    undefined=StrictUndefined,
    auto_reload=False,
)


def render_html(context: ReportContext) -> str:
    template = _ENV.get_template("report.html")
    return template.render(report=context)


__all__ = ["render_html"]
