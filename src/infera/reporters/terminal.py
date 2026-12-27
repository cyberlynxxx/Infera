"""Rich terminal reporter with findings table, attack-chain tree, and patch preview."""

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
) -> str:
    """Render a clean, Windows-safe Rich terminal report and return its text."""
    capture_console = console or Console(record=True, width=120, legacy_windows=True)

    active = result.active_findings
    suppressed = result.suppressed_findings
    counts: dict[Severity, int] = {sev: 0 for sev in Severity}
    for f in active:
        counts[f.severity] += 1

    header = (
        f"[bold]Infera Offline AI Security Scan[/bold]\n"
        f"Files scanned: {result.scanned_files} | "
        f"Resources: {result.resource_count} | "
        f"Graph edges: {result.edge_count} | "
        f"Rules loaded: {result.rule_count}\n"
        f"Active findings: [bold]{len(active)}[/bold] "
        f"([bold red]CRITICAL: {counts[Severity.CRITICAL]}[/bold red], "
        f"[red]HIGH: {counts[Severity.HIGH]}[/red], "
        f"[yellow]MEDIUM: {counts[Severity.MEDIUM]}[/yellow], "
        f"[cyan]LOW: {counts[Severity.LOW]}[/cyan]) | "
        f"Suppressed: {len(suppressed)} | "
        f"Attack chains: {len(result.attack_chain_findings)}"
    )
    capture_console.print(Panel(header, border_style="blue", box=box.ASCII))

    for warning in result.warnings:
        capture_console.print(f"[yellow][WARN][/yellow] {warning}")
    for err in result.parse_errors:
        capture_console.print(f"[red][PARSE ERROR][/red] {err}")

    if not active:
        capture_console.print("[bold green]PASS: No unsuppressed findings detected.[/bold green]")
        return capture_console.export_text() if console is None else ""

    table = Table(title="Security Findings", box=box.ASCII, show_lines=False)
    table.add_column("Severity", width=9)
    table.add_column("Rule ID", width=12)
    table.add_column("OWASP / MITRE", width=18)
    table.add_column("Location", overflow="fold")
    table.add_column("Title & Evidence", overflow="fold")

    for finding in active:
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

    chains = result.attack_chain_findings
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

    # Show deduplicated remediation patch previews for top highest-severity rules.
    seen_rules: set[str] = set()
    shown = 0
    for finding in active:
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
