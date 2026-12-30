"""In-memory What-If Blast Radius & remediation ROI simulator."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from infera.graph.blast_radius import analyze_blast_radius
from infera.models.finding import Finding
from infera.models.graph import InfrastructureGraph, NodeRole

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult


class SimulationResult(BaseModel):
    """Before/after delta of simulating remediation on selected nodes or rules."""

    applied_node_fixes: list[str] = Field(default_factory=list)
    applied_rule_fixes: list[str] = Field(default_factory=list)
    before_score: int
    after_score: int
    score_delta: int
    before_grade: str
    after_grade: str
    before_chains: int
    after_chains: int
    chains_broken: int
    before_findings: int
    after_findings: int
    findings_resolved: int
    before_exposed_jewels: int
    after_exposed_jewels: int
    crown_jewels_protected: int
    reduction_pct: float
    broken_chain_rules: list[str] = Field(default_factory=list)
    broken_node_ids: list[str] = Field(default_factory=list)
    broken_edge_keys: list[str] = Field(default_factory=list)
    remaining_chain_rules: list[str] = Field(default_factory=list)
    risk_curve: list[dict[str, object]] = Field(default_factory=list)


def _count_exposed_jewels(
    graph: InfrastructureGraph,
    chains: list[Finding],
    roles: dict[str, NodeRole],
) -> int:
    chain_addrs = {addr for c in chains for addr in c.chain_nodes}
    return sum(
        1
        for node in graph.nodes.values()
        if node.address in chain_addrs and roles.get(node.id) is NodeRole.CROWN_JEWEL
    )


def simulate_remediation(
    result: ScanResult,
    *,
    fix_nodes: list[str] | None = None,
    fix_rules: list[str] | None = None,
    top_chokepoints: int = 0,
    optimal_k: int = 0,
) -> SimulationResult:
    """Clone findings/graph state in memory and compute exact What-If risk reduction."""
    node_targets: set[str] = set()
    rule_targets: set[str] = set()

    known_rule_ids = {f.rule_id.upper() for f in result.findings}
    for raw in fix_nodes or []:
        tok = raw.strip()
        if not tok:
            continue
        if tok.upper() in known_rule_ids or tok.upper().startswith(("INF-", "ORG-")):
            rule_targets.add(tok.upper())
        else:
            node_targets.add(tok)

    for raw in fix_rules or []:
        tok = raw.strip().upper()
        if tok:
            rule_targets.add(tok)

    if optimal_k > 0:
        for step in result.blast_radius.optimal_plan[:optimal_k]:
            node_targets.add(step.node_address)
            node_targets.add(step.node_id)
    elif top_chokepoints > 0:
        for cp in result.blast_radius.chokepoints[:top_chokepoints]:
            node_targets.add(cp.node_address)
            node_targets.add(cp.node_id)

    # Resolve matching graph node IDs & addresses
    matched_node_ids: set[str] = set()
    matched_node_addrs: set[str] = set()
    for node in result.graph.nodes.values():
        if node.id in node_targets or node.address in node_targets or node.name in node_targets:
            matched_node_ids.add(node.id)
            matched_node_addrs.add(node.address)

    before_active = result.active_findings
    before_chains = [f for f in before_active if f.rule_id.startswith("INF-CHN-")]
    before_br = result.blast_radius

    remaining_findings: list[Finding] = []
    broken_chains: list[Finding] = []
    for f in result.findings:
        if f.suppressed or f.baselined:
            remaining_findings.append(f)
            continue
        if f.rule_id.upper() in rule_targets:
            if f.rule_id.startswith("INF-CHN-"):
                broken_chains.append(f)
            continue
        hits_node = (
            f.resource_id in matched_node_ids
            or f.resource_address in matched_node_addrs
            or any(addr in matched_node_addrs for addr in f.chain_nodes)
        )
        if hits_node:
            if f.rule_id.startswith("INF-CHN-"):
                broken_chains.append(f)
            continue
        remaining_findings.append(f)

    after_br = analyze_blast_radius(result.graph, remaining_findings, _compute_optimization=False)
    after_active = [f for f in remaining_findings if not f.suppressed and not f.baselined]
    after_chains = [f for f in after_active if f.rule_id.startswith("INF-CHN-")]

    before_jewels = _count_exposed_jewels(result.graph, before_chains, before_br.node_roles)
    after_jewels = _count_exposed_jewels(result.graph, after_chains, after_br.node_roles)

    broken_edge_keys: set[str] = set()
    for edge in result.graph.edges:
        if edge.source_id in matched_node_ids or edge.target_id in matched_node_ids:
            broken_edge_keys.add(f"{edge.source_id}->{edge.target_id}")

    score_delta = after_br.score - before_br.score
    reduction_pct = (
        round(((before_br.score - after_br.score) / before_br.score) * 100.0, 1)
        if before_br.score > 0
        else 0.0
    )

    return SimulationResult(
        applied_node_fixes=sorted(matched_node_addrs),
        applied_rule_fixes=sorted(rule_targets),
        before_score=before_br.score,
        after_score=after_br.score,
        score_delta=score_delta,
        before_grade=before_br.grade,
        after_grade=after_br.grade,
        before_chains=len(before_chains),
        after_chains=len(after_chains),
        chains_broken=len(before_chains) - len(after_chains),
        before_findings=len(before_active),
        after_findings=len(after_active),
        findings_resolved=len(before_active) - len(after_active),
        before_exposed_jewels=before_jewels,
        after_exposed_jewels=after_jewels,
        crown_jewels_protected=max(0, before_jewels - after_jewels),
        reduction_pct=reduction_pct,
        broken_chain_rules=sorted({c.rule_id for c in broken_chains}),
        broken_node_ids=sorted(matched_node_ids),
        broken_edge_keys=sorted(broken_edge_keys),
        remaining_chain_rules=sorted({c.rule_id for c in after_chains}),
        risk_curve=[
            pt.model_dump(mode="json")
            for pt in (
                before_br.risk_curve[: optimal_k + 1]
                if optimal_k > 0 and before_br.risk_curve
                else before_br.risk_curve
            )
        ],
    )


def render_simulation_terminal(sim: SimulationResult) -> str:
    """Render a concise Before vs After What-If simulation table."""
    buf = io.StringIO()
    console = Console(file=buf, width=115, legacy_windows=True)
    fixes = [*sim.applied_node_fixes, *sim.applied_rule_fixes]
    header = (
        f"[bold]Infera What-If Blast Radius Simulation[/bold]\n"
        f"Simulated Fixes ({len(fixes)}): {', '.join(fixes) if fixes else 'none'}\n"
        f"Risk Reduction: [bold green]{sim.reduction_pct:.1f}%[/bold green] "
        f"(Score {sim.before_score} -> {sim.after_score}, Grade {sim.before_grade} -> {sim.after_grade})"
    )
    console.print(Panel(header, border_style="cyan", box=box.ASCII))

    table = Table(box=box.ASCII, show_lines=False)
    table.add_column("Metric", width=26)
    table.add_column("Before", width=12)
    table.add_column("After", width=12)
    table.add_column("Delta", width=18)
    table.add_row(
        "Blast Radius Score",
        f"{sim.before_score}/100 ({sim.before_grade})",
        f"{sim.after_score}/100 ({sim.after_grade})",
        f"{sim.score_delta:+d} ({sim.reduction_pct:.1f}% reduction)",
    )
    table.add_row(
        "Attack Chains",
        str(sim.before_chains),
        str(sim.after_chains),
        f"-{sim.chains_broken} broken",
    )
    table.add_row(
        "Active Findings",
        str(sim.before_findings),
        str(sim.after_findings),
        f"-{sim.findings_resolved} resolved",
    )
    table.add_row(
        "Exposed Crown Jewels",
        str(sim.before_exposed_jewels),
        str(sim.after_exposed_jewels),
        f"{sim.crown_jewels_protected} protected",
    )
    console.print(table)
    if sim.risk_curve and len(sim.risk_curve) > 1:
        rc_table = Table(title="Risk Reduction Curve", box=box.ASCII, show_lines=False)
        rc_table.add_column("Step", width=6)
        rc_table.add_column("Fix Applied", overflow="fold")
        rc_table.add_column("Score", width=12)
        rc_table.add_column("Chains Left", width=12)
        rc_table.add_column("Jewels Saved", width=13)
        for pt in sim.risk_curve:
            step = int(str(pt.get("step", 0)))
            rc_table.add_row(
                f"#{step}" if step > 0 else "Base",
                str(pt.get("fix_label", "")),
                f"{pt.get('score', 0)}/100 ({pt.get('grade', '')})",
                str(pt.get("chains_remaining", 0)),
                str(pt.get("crown_jewels_protected", 0)),
            )
        console.print(rc_table)
    if sim.broken_chain_rules:
        console.print(f"Broken chain categories: {', '.join(sim.broken_chain_rules)}")
    return buf.getvalue()


def render_simulation_json(sim: SimulationResult) -> str:
    """Serialize a SimulationResult to deterministic JSON."""
    return json.dumps(sim.model_dump(mode="json"), indent=2)
