"""Output reporters for terminal, SARIF 2.1.0, JSON, Markdown, HTML, and unified diff."""

from infera.reporters.diff_reporter import render_diff_report
from infera.reporters.html_reporter import render_html_report
from infera.reporters.json_reporter import render_json_report
from infera.reporters.markdown import render_markdown_report
from infera.reporters.sarif import build_sarif_dict, render_sarif_report
from infera.reporters.terminal import render_terminal_report

__all__ = [
    "build_sarif_dict",
    "render_diff_report",
    "render_html_report",
    "render_json_report",
    "render_markdown_report",
    "render_sarif_report",
    "render_terminal_report",
]
