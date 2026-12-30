"""Mermaid flowchart and Graphviz DOT exporters for Infera infrastructure graphs."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from infera.models.graph import NodeRole

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult


def _mermaid_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n_{cleaned}"
    return cleaned


def _mermaid_label(text: str) -> str:
    return text.replace('"', "'").replace("[", "(").replace("]", ")").replace("\n", " ")


def _dot_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_mermaid_diagram(
    result: ScanResult,
    *,
    node_ids: set[str] | None = None,
    path_edges: list[tuple[str, str, str]] | None = None,
    max_nodes: int = 40,
) -> str:
    """Render a valid Mermaid `flowchart LR` grouped by Entry Points, Pivots, and Crown Jewels."""
    graph = result.graph
    br = result.blast_radius
    chokepoint_addrs = {cp.node_address for cp in br.chokepoints}
    chain_addrs = {a for ch in result.attack_chain_findings for a in ch.chain_nodes}

    if node_ids is not None:
        selected = [graph.nodes[nid] for nid in sorted(node_ids) if nid in graph.nodes]
    else:
        connected = {e.source_id for e in graph.edges} | {e.target_id for e in graph.edges}
        selected = [
            n for n in graph.nodes.values() if n.address in chain_addrs or n.id in connected
        ]
        if not selected:
            selected = list(graph.nodes.values())
        selected.sort(
            key=lambda n: (
                0 if n.address in chokepoint_addrs else 1,
                0 if n.address in chain_addrs else 1,
                n.address,
            )
        )
        selected = selected[:max_nodes]

    sel_ids = {n.id for n in selected}
    lanes: dict[str, list[tuple[str, str, str]]] = {
        "EntryPoints": [],
        "Pivots": [],
        "CrownJewels": [],
    }
    id_map: dict[str, str] = {}
    used_mids: set[str] = set()

    for n in selected:
        base_mid = _mermaid_id(n.address)
        mid = base_mid
        counter = 2
        while mid in used_mids:
            mid = f"{base_mid}_{counter}"
            counter += 1
        used_mids.add(mid)
        id_map[n.id] = mid
        role = br.node_roles.get(n.id, NodeRole.STANDARD)
        cls = (
            "choke"
            if n.address in chokepoint_addrs
            else (
                "entry"
                if role is NodeRole.ENTRY_POINT
                else ("jewel" if role is NodeRole.CROWN_JEWEL else "pivot")
            )
        )
        lbl = _mermaid_label(f"{n.name}\\n{n.resource_type}")
        bucket = (
            "EntryPoints"
            if role is NodeRole.ENTRY_POINT
            else ("CrownJewels" if role is NodeRole.CROWN_JEWEL else "Pivots")
        )
        lanes[bucket].append((mid, lbl, cls))

    lines = [
        "flowchart LR",
        "  classDef entry fill:#3a1618,stroke:#ff453a,color:#f5f5f7,stroke-width:1.5px;",
        "  classDef pivot fill:#2c2210,stroke:#ff9f0a,color:#f5f5f7,stroke-width:1.5px;",
        "  classDef choke fill:#36240c,stroke:#ff9f0a,color:#f5f5f7,stroke-width:2.5px,stroke-dasharray: 5 3;",
        "  classDef jewel fill:#271533,stroke:#bf5af2,color:#f5f5f7,stroke-width:1.5px;",
    ]
    titles = {
        "EntryPoints": "Entry Points",
        "Pivots": "Pivots and Chokepoints",
        "CrownJewels": "Crown Jewels",
    }
    for key in ("EntryPoints", "Pivots", "CrownJewels"):
        items = lanes[key]
        if not items:
            continue
        lines.append(f'  subgraph {key}["{titles[key]}"]')
        for mid, lbl, cls in items:
            lines.append(f'    {mid}["{lbl}"]:::{cls}')
        lines.append("  end")

    seen_edges: set[tuple[str, str, str]] = set()
    if path_edges is not None:
        for src, tgt, lbl in path_edges:
            if src in id_map and tgt in id_map:
                sig = (id_map[src], id_map[tgt], _mermaid_label(lbl))
                if sig not in seen_edges:
                    seen_edges.add(sig)
                    lines.append(f'  {sig[0]} -->|"{sig[2]}"| {sig[1]}')
    else:
        for e in graph.edges:
            if e.source_id in sel_ids and e.target_id in sel_ids:
                sig = (id_map[e.source_id], id_map[e.target_id], _mermaid_label(e.label))
                if sig not in seen_edges:
                    seen_edges.add(sig)
                    lines.append(f'  {sig[0]} -->|"{sig[2]}"| {sig[1]}')

    return "\n".join(lines) + "\n"


def render_dot_diagram(
    result: ScanResult,
    *,
    node_ids: set[str] | None = None,
    path_edges: list[tuple[str, str, str]] | None = None,
    max_nodes: int = 50,
) -> str:
    """Render a valid Graphviz DOT `digraph infera`."""
    graph = result.graph
    br = result.blast_radius
    chokepoint_addrs = {cp.node_address for cp in br.chokepoints}
    chain_addrs = {a for ch in result.attack_chain_findings for a in ch.chain_nodes}

    if node_ids is not None:
        selected = [graph.nodes[nid] for nid in sorted(node_ids) if nid in graph.nodes]
    else:
        connected = {e.source_id for e in graph.edges} | {e.target_id for e in graph.edges}
        selected = [
            n for n in graph.nodes.values() if n.address in chain_addrs or n.id in connected
        ]
        if not selected:
            selected = list(graph.nodes.values())
        selected = selected[:max_nodes]

    sel_ids = {n.id for n in selected}
    lines = [
        "digraph infera {",
        '  rankdir=LR;',
        '  bgcolor="#0D0D11";',
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontcolor="#F5F5F7", fillcolor="#18181F", color="#3A3A44"];',
        '  edge [fontname="Helvetica", fontsize=10, fontcolor="#A1A1AA", color="#636366"];',
    ]
    for n in selected:
        role = br.node_roles.get(n.id, NodeRole.STANDARD)
        color = (
            "#FF9F0A"
            if n.address in chokepoint_addrs
            else (
                "#FF453A"
                if role is NodeRole.ENTRY_POINT
                else ("#BF5AF2" if role is NodeRole.CROWN_JEWEL else "#FF9F0A")
            )
        )
        style = "rounded,filled,dashed" if n.address in chokepoint_addrs else "rounded,filled"
        lbl = _dot_escape(f"{n.name}\\n{n.resource_type}")
        nid = _dot_escape(n.id)
        lines.append(f'  "{nid}" [label="{lbl}", color="{color}", style="{style}"];')

    seen_edges: set[tuple[str, str, str]] = set()
    if path_edges is not None:
        for src, tgt, lbl in path_edges:
            if src in sel_ids and tgt in sel_ids:
                sig = (src, tgt, lbl)
                if sig not in seen_edges:
                    seen_edges.add(sig)
                    lines.append(
                        f'  "{_dot_escape(src)}" -> "{_dot_escape(tgt)}" [label="{_dot_escape(lbl)}"];'
                    )
    else:
        for e in graph.edges:
            if e.source_id in sel_ids and e.target_id in sel_ids:
                sig = (e.source_id, e.target_id, e.label)
                if sig not in seen_edges:
                    seen_edges.add(sig)
                    lines.append(
                        f'  "{_dot_escape(e.source_id)}" -> "{_dot_escape(e.target_id)}" [label="{_dot_escape(e.label)}"];'
                    )

    lines.append("}")
    return "\n".join(lines) + "\n"
