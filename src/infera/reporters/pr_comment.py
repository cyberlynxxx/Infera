"""Concise, zero-emoji Markdown GitHub PR comment reporter."""

from __future__ import annotations

from typing import TYPE_CHECKING

from infera.models.finding import Severity

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult
    from infera.engine.trend import ScanDiffResult


def render_pr_comment(
    result: ScanResult,
    *,
    diff_summary: ScanDiffResult | None = None,
) -> str:
    """Render a crisp Markdown pull-request security review comment."""
    active = result.active_findings
    br = result.blast_radius
    counts = {s: sum(1 for f in active if f.severity is s) for s in Severity}

    score_line = f"**Blast Radius:** `{br.score}/100` (Grade `{br.grade}`)"
    if diff_summary is not None:
        sign = "+" if diff_summary.score_delta >= 0 else ""
        score_line = (
            f"**Blast Radius:** `{diff_summary.old_score}/100 ({diff_summary.old_grade})` -> "
            f"`{diff_summary.new_score}/100 ({diff_summary.new_grade})` (`{sign}{diff_summary.score_delta}`)"
        )

    lines = [
        "## Infera Security Review",
        "",
        f"{score_line} | **Active:** `{len(active)}` | **Attack Chains:** `{len(result.attack_chain_findings)}`",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| Critical | {counts[Severity.CRITICAL]} |",
        f"| High | {counts[Severity.HIGH]} |",
        f"| Medium | {counts[Severity.MEDIUM]} |",
        f"| Low | {counts[Severity.LOW]} |",
        "",
    ]

    if diff_summary is not None:
        lines.extend(
            [
                "### Delta vs Baseline Scan",
                "",
                f"- New findings: `{len(diff_summary.new_findings)}`",
                f"- Resolved findings: `{len(diff_summary.resolved_findings)}`",
                f"- New attack chains: `{len(diff_summary.new_chains)}`",
                f"- Broken attack chains: `{len(diff_summary.broken_chains)}`",
                "",
            ]
        )

    if br.chokepoints:
        top = br.chokepoints[0]
        lines.extend(
            [
                "### Fix First (Top Chokepoint)",
                "",
                f"`{top.node_address}` — {top.summary} (downstream assets: `{top.downstream_crown_jewels}`).",
                "",
            ]
        )

    chains = result.attack_chain_findings
    if chains:
        lines.extend(["### Active Attack Chains", ""])
        for ch in chains[:10]:
            lines.append(f"- `{ch.rule_id}` {ch.title} (`{ch.location.file_path}:{ch.location.start_line}`)")
        if len(chains) > 10:
            lines.append(f"- ...and `{len(chains) - 10}` more")
        lines.append("")

    if active:
        lines.extend(
            [
                "<details>",
                f"<summary>View findings ({len(active)})</summary>",
                "",
                "| Severity | Rule | Location | Title |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in active[:40]:
            title = f.title.replace("|", "\\|")
            lines.append(
                f"| {f.severity.value.upper()} | `{f.rule_id}` | "
                f"`{f.location.file_path}:{f.location.start_line}` | {title} |"
            )
        lines.extend(["", "</details>", ""])

    return "\n".join(lines)


def render_scan_diff_pr_comment(diff: ScanDiffResult) -> str:
    """Render a standalone PR comment strictly from a ScanDiffResult."""
    sign = "+" if diff.score_delta >= 0 else ""
    lines = [
        "## Infera Scan Delta",
        "",
        f"**Blast Radius:** `{diff.old_score}/100 ({diff.old_grade})` -> "
        f"`{diff.new_score}/100 ({diff.new_grade})` (`{sign}{diff.score_delta}`)",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| New findings | {len(diff.new_findings)} |",
        f"| Resolved findings | {len(diff.resolved_findings)} |",
        f"| Unchanged findings | {diff.unchanged_count} |",
        f"| New attack chains | {len(diff.new_chains)} |",
        f"| Broken attack chains | {len(diff.broken_chains)} |",
        "",
    ]
    if diff.new_findings:
        lines.extend(
            [
                "<details>",
                f"<summary>New findings ({len(diff.new_findings)})</summary>",
                "",
                "| Severity | Rule | Resource |",
                "| :--- | :--- | :--- |",
            ]
        )
        for f in diff.new_findings[:30]:
            lines.append(
                f"| {str(f.get('severity', '')).upper()} | `{f.get('rule_id', '')}` | `{f.get('resource_address', '')}` |"
            )
        lines.extend(["", "</details>", ""])
    return "\n".join(lines)
