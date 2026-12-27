"""Compact Markdown reporter suitable for pull request review comments."""

from __future__ import annotations

from infera.engine.runner import ScanResult
from infera.models.finding import Severity


def render_markdown_report(result: ScanResult) -> str:
    """Render a compact PR-comment Markdown security summary."""
    active = result.active_findings
    counts = {
        sev: sum(1 for f in active if f.severity is sev)
        for sev in Severity
    }

    lines: list[str] = [
        "## Infera Cloud & AI Security Scan",
        "",
        (
            f"**Blast Radius:** {result.blast_radius.score}/100 (Grade {result.blast_radius.grade}) | "
            f"**Files:** {result.scanned_files} | "
            f"**Resources:** {result.resource_count} | "
            f"**Active Findings:** {len(active)} "
            f"(CRITICAL: {counts[Severity.CRITICAL]}, HIGH: {counts[Severity.HIGH]}, "
            f"MEDIUM: {counts[Severity.MEDIUM]}, LOW: {counts[Severity.LOW]}) | "
            f"**Attack Chains:** {len(result.attack_chain_findings)} | "
            f"**Baselined:** {len(result.baselined_findings)} | "
            f"**Suppressed:** {len(result.suppressed_findings)}"
        ),
        "",
    ]

    if result.git_diff is not None:
        sign = "+" if result.git_diff.blast_radius_delta >= 0 else ""
        lines.extend(
            [
                f"> **PR Differential (`{result.git_diff.base_ref}`):** "
                f"{len(result.git_diff.changed_files)} changed files, "
                f"{result.git_diff.touched_findings} touched findings, "
                f"Blast Radius Delta `{sign}{result.git_diff.blast_radius_delta}`",
                "",
            ]
        )

    if result.blast_radius.chokepoints:
        lines.append("### Top Chokepoints (Remediation ROI)")
        lines.append("")
        for cp in result.blast_radius.chokepoints:
            lines.append(f"- **`{cp.node_address}`** ({cp.node_role.value}): {cp.summary}")
        lines.append("")

    if result.warnings:
        lines.append("### Warnings")
        for warn in result.warnings:
            lines.append(f"- {warn}")
        lines.append("")

    if not active:
        lines.append("PASS: No unsuppressed security findings detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule ID | OWASP / MITRE | Resource | Location | Evidence |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for finding in active:
        fw = ", ".join([*finding.compliance.owasp_llm, *finding.compliance.mitre_atlas])
        loc = f"`{finding.location.file_path}:{finding.location.start_line}`"
        ev = finding.evidence.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| **{finding.severity.value.upper()}** | `{finding.rule_id}` | "
            f"{fw} | `{finding.resource_address}` | {loc} | {ev} |"
        )
    lines.append("")

    chains = result.attack_chain_findings
    if chains:
        lines.append("### Multi-Hop AI Attack Chains")
        lines.append("")
        for chain in chains:
            path_str = " -> ".join(f"`{n}`" for n in chain.chain_nodes)
            lines.append(f"- **`{chain.rule_id}`** ({chain.title}): {path_str}")
        lines.append("")

    lines.append("<details><summary>Remediation Patches</summary>")
    lines.append("")
    seen_rules: set[str] = set()
    for finding in active:
        if finding.rule_id in seen_rules or not finding.remediation.patch_snippet:
            continue
        seen_rules.add(finding.rule_id)
        lines.append(f"#### `{finding.rule_id}` - {finding.title}")
        lines.append("```")
        lines.append(finding.remediation.patch_snippet)
        lines.append("```")
        lines.append("")
    lines.append("</details>")
    return "\n".join(lines)
