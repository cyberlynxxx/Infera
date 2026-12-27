"""Compliance report renderers (terminal, JSON, Markdown, and offline HTML)."""

from __future__ import annotations

import html
import io
import json

from rich import box
from rich.console import Console
from rich.table import Table

from infera.compliance.frameworks import ComplianceReport


def render_compliance_report(
    report: ComplianceReport,
    output_format: str = "terminal",
) -> str:
    """Render a ComplianceReport in terminal, JSON, Markdown, or HTML format."""
    fmt = output_format.lower()
    if fmt == "json":
        return json.dumps(report.model_dump(mode="json"), indent=2)

    if fmt == "markdown":
        lines = [
            "## Infera AI Compliance Report",
            "",
            f"**Target:** `{report.target_path}`",
            "",
            "| Framework | Controls | Passed | Failed | Score |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        for fw in report.frameworks:
            lines.append(
                f"| **{fw.framework_name}** | {fw.total_controls} | "
                f"{fw.passed_controls} | {fw.failed_controls} | **{fw.pass_percentage:.1f}%** |"
            )
        lines.append("")
        for fw in report.frameworks:
            failing = [c for c in fw.controls if c.status == "FAIL"]
            if not failing:
                continue
            lines.append(f"### {fw.framework_name} — Failing Controls")
            for ctrl in failing:
                lines.append(
                    f"- **`{ctrl.control_id}`**: {', '.join(ctrl.failing_rules)}"
                )
            lines.append("")
        return "\n".join(lines)

    if fmt == "html":
        rows = "".join(
            f"<tr><td><strong>{html.escape(fw.framework_name)}</strong></td>"
            f"<td>{fw.total_controls}</td><td>{fw.passed_controls}</td>"
            f"<td>{fw.failed_controls}</td><td><strong>{fw.pass_percentage:.1f}%</strong></td></tr>"
            for fw in report.frameworks
        )
        return (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
            "<title>Infera Compliance Report</title>"
            "<style>body{background:#0b0f17;color:#e6edf7;font-family:sans-serif;padding:28px}"
            "table{width:100%;border-collapse:collapse}th,td{padding:10px;border-bottom:1px solid #25324a;text-align:left}</style>"
            f"</head><body><h1>Infera Compliance Report</h1><p>{html.escape(report.target_path)}</p>"
            f"<table><thead><tr><th>Framework</th><th>Controls</th><th>Passed</th><th>Failed</th><th>Score</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>"
        )

    console = Console(file=io.StringIO(), record=True, width=115, legacy_windows=True)
    summary_table = Table(title="Compliance Framework Summary", box=box.ASCII)
    summary_table.add_column("Framework", width=26)
    summary_table.add_column("Controls", width=9)
    summary_table.add_column("Passed", width=8)
    summary_table.add_column("Failed", width=8)
    summary_table.add_column("Pass %", width=9)
    summary_table.add_column("Failing Controls", overflow="fold")

    for fw in report.frameworks:
        failing_ids = [c.control_id for c in fw.controls if c.status == "FAIL"]
        color = "green" if fw.failed_controls == 0 else ("yellow" if fw.pass_percentage >= 50 else "red")
        summary_table.add_row(
            fw.framework_name,
            str(fw.total_controls),
            str(fw.passed_controls),
            str(fw.failed_controls),
            f"[{color}]{fw.pass_percentage:.1f}%[/{color}]",
            ", ".join(failing_ids) if failing_ids else "None",
        )
    console.print(summary_table)
    return console.export_text()
