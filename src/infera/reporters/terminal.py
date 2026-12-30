"""Rich terminal reporter with Blast Radius score, Chokepoints, attack-chain tree, and patch preview."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from infera.engine.runner import ScanResult
from infera.models.finding import Severity

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


def render_terminal_report(
    result: ScanResult,
    console: Console | None = None,
    *,
    max_patches: int = 5,
    max_code_frames: int = 3,
    show_chokepoints: bool = True,
    show_narratives: bool = False,
    max_rows: int | None = None,
) -> str:
    """Render a clean, Windows-safe Rich terminal report and return its text."""
    capture_console = console or Console(record=True, width=120, legacy_windows=True)

    active = result.active_findings
    suppressed = result.suppressed_findings
    baselined = result.baselined_findings
    counts: dict[Severity, int] = {sev: 0 for sev in Severity}
    for f in active:
        counts[f.severity] += 1

    br = result.blast_radius
    br_color = "bold red" if br.score >= 80 else ("red" if br.score >= 60 else ("yellow" if br.score >= 40 else "green"))
    diff_line = ""
    if result.git_diff is not None:
        sign = "+" if result.git_diff.blast_radius_delta >= 0 else ""
        diff_line = (
            f"\nGit Diff ({result.git_diff.base_ref}): "
            f"{len(result.git_diff.changed_files)} changed files | "
            f"Touched findings: {result.git_diff.touched_findings} | "
            f"Blast Radius Delta: {sign}{result.git_diff.blast_radius_delta}"
        )

    header = (
        f"[bold]Infera Offline Cloud & AI Security Platform[/bold]\n"
        f"Files: {result.scanned_files} | "
        f"Resources: {result.resource_count} | "
        f"Edges: {result.edge_count} | "
        f"Rules: {result.rule_count} | "
        f"Elapsed: {result.elapsed_ms} ms\n"
        f"Blast Radius Score: [{br_color}]{br.score}/100 (Grade {br.grade})[/{br_color}] | "
        f"Entry Points: {br.entry_point_count} | "
        f"Pivots: {br.pivot_count} | "
        f"Crown Jewels: {br.crown_jewel_count}\n"
        f"Active: [bold]{len(active)}[/bold] "
        f"([bold red]CRITICAL: {counts[Severity.CRITICAL]}[/bold red], "
        f"[red]HIGH: {counts[Severity.HIGH]}[/red], "
        f"[yellow]MEDIUM: {counts[Severity.MEDIUM]}[/yellow], "
        f"[cyan]LOW: {counts[Severity.LOW]}[/cyan])\n"
        f"Suppressed: {len(suppressed)} | "
        f"Baselined: {len(baselined)} | "
        f"Attack chains: {len(result.attack_chain_findings)}"
        f"{diff_line}"
    )
    capture_console.print(Panel(header, border_style="blue", box=box.ASCII))

    for warning in result.warnings:
        capture_console.print(f"[yellow][WARN][/yellow] {warning}")
    for err in result.parse_errors:
        capture_console.print(f"[red][PARSE ERROR][/red] {err}")

    if show_chokepoints and br.chokepoints:
        cp_table = Table(
            title="Top Chokepoints (Remediation ROI)",
            box=box.ASCII,
            show_lines=False,
        )
        cp_table.add_column("Rank", width=5)
        cp_table.add_column("Chokepoint Node", overflow="fold")
        cp_table.add_column("Role", width=12)
        cp_table.add_column("Chains Broken", width=14)
        cp_table.add_column("Path Reduction", width=15)
        for idx, cp in enumerate(br.chokepoints, start=1):
            cp_table.add_row(
                f"#{idx}",
                cp.node_address,
                cp.node_role.value,
                f"{cp.chains_broken}/{cp.total_chains}",
                f"{cp.reduction_pct:.0f}%",
            )
        capture_console.print(cp_table)

    if br.optimal_plan and len(br.risk_curve) > 1:
        opt_table = Table(
            title="Optimal Remediation Plan (Exact Hitting-Set)",
            box=box.ASCII,
            show_lines=False,
        )
        opt_table.add_column("Step", width=6)
        opt_table.add_column("Fix Node", overflow="fold")
        opt_table.add_column("Score", width=11)
        opt_table.add_column("Chains Left", width=12)
        opt_table.add_column("Jewels Saved", width=13)
        for pt in br.risk_curve[1:]:
            opt_table.add_row(
                f"#{pt.step}",
                pt.fix_label.replace(f"Fix #{pt.step}: ", ""),
                f"{pt.score}/100 ({pt.grade})",
                str(pt.chains_remaining),
                str(pt.crown_jewels_protected),
            )
        capture_console.print(opt_table)

    if not active:
        capture_console.print("[bold green]PASS: No unsuppressed findings detected.[/bold green]")
        return capture_console.export_text() if console is None else ""

    table_rows = active
    if max_rows is not None:
        seen_rule_ids: set[str] = set()
        table_rows = []
        for candidate in active:
            if candidate.rule_id in seen_rule_ids:
                continue
            seen_rule_ids.add(candidate.rule_id)
            table_rows.append(candidate)
            if len(table_rows) >= max_rows:
                break

    table = Table(title="Security Findings", box=box.ASCII, show_lines=False)
    table.add_column("Severity", width=9)
    table.add_column("Rule ID", width=12)
    table.add_column("OWASP / MITRE", width=18)
    table.add_column("Location", overflow="fold")
    table.add_column("Title & Evidence", overflow="fold")

    for finding in table_rows:
        style = _SEVERITY_STYLE[finding.severity]
        frameworks = ", ".join([*finding.compliance.owasp_llm, *finding.compliance.mitre_atlas])
        loc = f"{finding.location.file_path}:{finding.location.start_line}"
        detail = f"{finding.title}\n[dim]{finding.resource_address} - {finding.evidence}[/dim]"
        table.add_row(
            f"[{style}]{finding.severity.value.upper()}[/{style}]",
            finding.rule_id,
            frameworks,
            loc,
            detail,
        )
    capture_console.print(table)
    if len(table_rows) < len(active):
        capture_console.print(
            f"[dim]Showing {len(table_rows)} of {len(active)} active findings (first per rule).[/dim]"
        )

    chains = result.attack_chain_findings
    if max_rows is not None:
        seen_chain_ids: set[str] = set()
        unique_chains = []
        for chain_candidate in chains:
            if chain_candidate.rule_id in seen_chain_ids:
                continue
            seen_chain_ids.add(chain_candidate.rule_id)
            unique_chains.append(chain_candidate)
        chains = unique_chains[: max(3, max_rows // 2)]
    if chains:
        tree = Tree("[bold red]Multi-Hop AI Attack Chains[/bold red]")
        for chain in chains:
            branch = tree.add(
                f"[bold red]{chain.rule_id}[/bold red] - {chain.title} "
                f"([dim]{chain.location.file_path}:{chain.location.start_line}[/dim])"
            )
            for edge_desc in chain.chain_edges:
                branch.add(edge_desc)
        capture_console.print(tree)

    if show_narratives and result.narratives:
        n_tree = Tree("[bold yellow]Red Team Kill-Chain Narratives (MITRE ATLAS)[/bold yellow]")
        for narr in result.narratives:
            branch = n_tree.add(
                f"[bold]{narr.chain_rule_id}[/bold] - {narr.title} ([dim]{narr.resource_address}[/dim])"
            )
            for phase in narr.phases:
                branch.add(
                    f"[{phase.phase} | {phase.technique}] {phase.resource} ({phase.location}): {phase.detail}"
                )
            for check in narr.blue_team_checks[:2]:
                branch.add(f"[dim]Blue Team Check: {check}[/dim]")
        capture_console.print(n_tree)

    if max_code_frames > 0:
        seen_cf_rules: set[str] = set()
        cf_shown = 0
        for finding in active:
            if cf_shown >= max_code_frames:
                break
            if finding.severity not in {Severity.CRITICAL, Severity.HIGH}:
                continue
            if finding.rule_id in seen_cf_rules or finding.code_snippet is None:
                continue
            seen_cf_rules.add(finding.rule_id)
            snip = finding.code_snippet
            frame_lines = [
                f"[bold red]{finding.severity.value}[/bold red][[bold]{finding.rule_id}[/bold]]: {finding.title}",
                f"  --> {snip.file_path}:{snip.highlight_line}:{snip.highlight_col_start} [dim](confidence: {finding.confidence.value.upper()})[/dim]",
                "   |",
            ]
            for ln, txt in snip.lines:
                mark = ">" if ln == snip.highlight_line else " "
                frame_lines.append(f"{ln:>3}{mark}| {txt}")
                if ln == snip.highlight_line:
                    pad = " " * max(0, snip.highlight_col_start - 1)
                    span = "^" * max(1, min(40, snip.highlight_col_end - snip.highlight_col_start + 1))
                    frame_lines.append(f"   | {pad}[bold red]{span}[/bold red] {finding.evidence[:90]}")
            if finding.taint_trace:
                frame_lines.append(f"   = trace: {' -> '.join(finding.taint_trace[:4])}")
            if finding.remediation.steps:
                frame_lines.append(f"   = help: {finding.remediation.steps[0][:100]}")
            capture_console.print(Text.from_markup("\n".join(frame_lines)))
            capture_console.print("")
            cf_shown += 1

    seen_rules: set[str] = set()
    shown = 0
    for finding in active:
        if shown >= max_patches:
            break
        if finding.rule_id in seen_rules or not finding.remediation.patch_snippet:
            continue
        seen_rules.add(finding.rule_id)
        capture_console.print(
            Panel(
                Text(finding.remediation.patch_snippet),
                title=f"Remediation Patch: {finding.rule_id} ({finding.resource_address})",
                border_style="green",
                box=box.ASCII,
            )
        )
        shown += 1
        if shown >= max_patches:
            break

    return capture_console.export_text() if console is None else ""
