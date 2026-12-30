"""Output reporters for terminal, SARIF 2.1.0, JSON, Markdown, HTML, diagrams, and unified diff."""

from infera.reporters.diagram_reporter import render_dot_diagram, render_mermaid_diagram
from infera.reporters.diff_reporter import render_diff_report
from infera.reporters.html_reporter import render_html_report
from infera.reporters.json_reporter import render_json_report
from infera.reporters.markdown import render_markdown_report
from infera.reporters.pr_comment import render_pr_comment, render_scan_diff_pr_comment
from infera.reporters.sarif import build_sarif_dict, render_sarif_report
from infera.reporters.terminal import render_terminal_report

__all__ = [
    "build_sarif_dict",
    "render_diff_report",
    "render_dot_diagram",
    "render_html_report",
    "render_json_report",
    "render_markdown_report",
    "render_mermaid_diagram",
    "render_pr_comment",
    "render_sarif_report",
    "render_scan_diff_pr_comment",
    "render_terminal_report",
]
