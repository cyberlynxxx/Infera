"""Offline Graph Query Engine (`infera query`)."""

from __future__ import annotations

import io
import json
import re
from collections import deque
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field
from rich import box
from rich.console import Console
from rich.table import Table

from infera.models.graph import EdgeType, NodeRole
from infera.models.resource import ResourceNode
from infera.reporters.diagram_reporter import render_dot_diagram, render_mermaid_diagram

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult

_MAX_HOPS = 8
_MAX_PATHS = 60

_ROLE_ALIASES: dict[str, NodeRole] = {
    "entry": NodeRole.ENTRY_POINT,
    "entry_point": NodeRole.ENTRY_POINT,
    "pivot": NodeRole.PIVOT,
    "crown_jewel": NodeRole.CROWN_JEWEL,
    "jewel": NodeRole.CROWN_JEWEL,
    "standard": NodeRole.STANDARD,
}

_PATH_FUNC_RE = re.compile(r"""^(path_from|path_to)\(\s*['"]([^'"]+)['"]\s*\)$""", re.I)
_FILTER_CLAUSE_RE = re.compile(r"""^([a-zA-Z_]+)\s*==\s*['"]?([^'"]+)['"]?$""")


class QueryNodeHit(BaseModel):
    """Matched node returned by `infera query`."""

    id: str
    address: str
    resource_type: str
    provider: str
    role: str
    repo: str = ""
    location: str
    is_chokepoint: bool = False
    rule_ids: list[str] = Field(default_factory=list)


class QueryPathHit(BaseModel):
    """Matched directed path returned by `infera query`."""

    hops: int
    node_ids: list[str]
    addresses: list[str]
    edge_labels: list[str]
    rule_ids: list[str] = Field(default_factory=list)


class GraphQueryResult(BaseModel):
    """Structured result of an offline graph query."""

    expression: str
    mode: Literal["nodes", "paths"]
    matched_nodes: list[QueryNodeHit] = Field(default_factory=list)
    matched_paths: list[QueryPathHit] = Field(default_factory=list)


def _node_matches_token(
    node: ResourceNode,
    token: str,
    role: NodeRole,
    chokepoint_addrs: set[str],
) -> bool:
    t = token.strip().lower()
    if t == "*":
        return True
    if t == "chokepoint":
        return node.address in chokepoint_addrs
    if t in _ROLE_ALIASES:
        return role is _ROLE_ALIASES[t]
    if t.startswith("type:"):
        sub = t[5:].strip()
        return sub in node.resource_type.lower()
    return t in node.address.lower() or t in node.name.lower()


def _node_hit(
    node: ResourceNode,
    result: ScanResult,
    chokepoint_addrs: set[str],
    rules_by_addr: dict[str, list[str]],
) -> QueryNodeHit:
    role = result.blast_radius.node_roles.get(node.id, NodeRole.STANDARD)
    return QueryNodeHit(
        id=node.id,
        address=node.address,
        resource_type=node.resource_type,
        provider=node.provider.value,
        role=role.value,
        repo=node.repo_root,
        location=f"{node.location.file_path}:{node.location.start_line}",
        is_chokepoint=node.address in chokepoint_addrs,
        rule_ids=sorted(set(rules_by_addr.get(node.address, []))),
    )


def _bfs_paths(
    result: ScanResult,
    starts: list[str],
    goal_ids: set[str],
    *,
    allow_intermediate: bool,
) -> list[QueryPathHit]:
    graph = result.graph
    rules_by_addr: dict[str, list[str]] = {}
    for f in result.active_findings:
        rules_by_addr.setdefault(f.resource_address, []).append(f.rule_id)

    hits: list[QueryPathHit] = []
    seen_sigs: set[tuple[str, ...]] = set()
    for start_id in starts:
        if len(hits) >= _MAX_PATHS:
            break
        queue: deque[tuple[list[str], list[str]]] = deque([([start_id], [])])
        while queue and len(hits) < _MAX_PATHS:
            path, labels = queue.popleft()
            cur = path[-1]
            if len(path) >= 2 and cur in goal_ids:
                sig = tuple(path)
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    addrs = [graph.nodes[nid].address for nid in path]
                    rids = sorted({rid for a in addrs for rid in rules_by_addr.get(a, [])})
                    hits.append(
                        QueryPathHit(
                            hops=len(path) - 1,
                            node_ids=path,
                            addresses=addrs,
                            edge_labels=labels,
                            rule_ids=rids,
                        )
                    )
                continue
            if not allow_intermediate and len(path) >= 2:
                continue
            if len(path) - 1 >= _MAX_HOPS:
                continue
            for edge in graph.outgoing(cur):
                if edge.target_id not in path:
                    queue.append(([*path, edge.target_id], [*labels, edge.label]))
    return hits


def run_graph_query(result: ScanResult, expr: str) -> GraphQueryResult:
    """Evaluate a deterministic path or node-filter query against `ScanResult.graph`."""
    cleaned = expr.strip()
    if not cleaned:
        raise ValueError("Query expression cannot be empty.")

    graph = result.graph
    roles = result.blast_radius.node_roles
    chokepoint_addrs = {cp.node_address for cp in result.blast_radius.chokepoints}
    rules_by_addr: dict[str, list[str]] = {}
    for f in result.active_findings:
        rules_by_addr.setdefault(f.resource_address, []).append(f.rule_id)

    # 1. path_from("...") / path_to("...")
    fn_match = _PATH_FUNC_RE.match(cleaned)
    if fn_match is not None:
        fn_name, needle = fn_match.group(1).lower(), fn_match.group(2).lower()
        all_ids = set(graph.nodes)
        if fn_name == "path_from":
            starts = [n.id for n in graph.nodes.values() if needle in n.address.lower() or needle in n.name.lower()]
            paths = _bfs_paths(result, starts, all_ids, allow_intermediate=True)
        else:
            goals = {n.id for n in graph.nodes.values() if needle in n.address.lower() or needle in n.name.lower()}
            starts = [n.id for n in graph.nodes.values() if n.id not in goals]
            paths = _bfs_paths(result, starts, goals, allow_intermediate=True)
        matched_ids = {nid for p in paths for nid in p.node_ids}
        return GraphQueryResult(
            expression=cleaned,
            mode="paths",
            matched_nodes=[_node_hit(graph.nodes[i], result, chokepoint_addrs, rules_by_addr) for i in sorted(matched_ids)],
            matched_paths=paths,
        )

    # 2. Path pattern: A -> * -> B  or  A -> B
    if "->" in cleaned:
        parts = [p.strip() for p in cleaned.split("->") if p.strip()]
        if len(parts) < 2:
            raise ValueError(f"Invalid path query '{cleaned}'. Example: 'entry -> * -> crown_jewel'")
        src_tok = parts[0]
        dst_tok = parts[-1]
        allow_wild = len(parts) > 2 or "*" in parts[1:-1]
        starts = [
            n.id
            for n in graph.nodes.values()
            if _node_matches_token(n, src_tok, roles.get(n.id, NodeRole.STANDARD), chokepoint_addrs)
        ]
        goals = {
            n.id
            for n in graph.nodes.values()
            if _node_matches_token(n, dst_tok, roles.get(n.id, NodeRole.STANDARD), chokepoint_addrs)
        }
        paths = _bfs_paths(result, starts, goals, allow_intermediate=allow_wild)
        matched_ids = {nid for p in paths for nid in p.node_ids}
        return GraphQueryResult(
            expression=cleaned,
            mode="paths",
            matched_nodes=[_node_hit(graph.nodes[i], result, chokepoint_addrs, rules_by_addr) for i in sorted(matched_ids)],
            matched_paths=paths,
        )

    # 3. Node filter query: field == "value" [and field == "value"]
    esc_nodes = {e.source_id for e in graph.edges if e.edge_type is EdgeType.ESCALATES_TO}
    clauses = [c.strip() for c in re.split(r"\s+and\s+", cleaned, flags=re.I) if c.strip()]
    parsed_clauses: list[tuple[str, str]] = []
    for cl in clauses:
        m = _FILTER_CLAUSE_RE.match(cl)
        if m is None:
            raise ValueError(
                f"Unsupported query syntax '{cl}'. Try 'entry -> * -> crown_jewel' or 'role == \"chokepoint\"'."
            )
        parsed_clauses.append((m.group(1).lower(), m.group(2).strip().lower()))

    hits: list[QueryNodeHit] = []
    for node in sorted(graph.nodes.values(), key=lambda x: x.address):
        role = roles.get(node.id, NodeRole.STANDARD)
        ok = True
        for field, val in parsed_clauses:
            if field == "role":
                if val == "chokepoint":
                    ok = node.address in chokepoint_addrs
                else:
                    target_role = _ROLE_ALIASES.get(val)
                    ok = role is target_role if target_role is not None else role.value == val
            elif field == "provider":
                ok = node.provider.value.lower() == val
            elif field == "type":
                ok = val in node.resource_type.lower()
            elif field == "repo":
                ok = node.repo_root.lower() == val
            elif field == "has_escalation":
                want = val == "true"
                ok = (node.id in esc_nodes) is want
            else:
                raise ValueError(f"Unknown query field '{field}'.")
            if not ok:
                break
        if ok:
            hits.append(_node_hit(node, result, chokepoint_addrs, rules_by_addr))

    return GraphQueryResult(expression=cleaned, mode="nodes", matched_nodes=hits)


def _query_edges(qres: GraphQueryResult) -> list[tuple[str, str, str]]:
    edges: list[tuple[str, str, str]] = []
    for p in qres.matched_paths:
        for i in range(len(p.node_ids) - 1):
            lbl = p.edge_labels[i] if i < len(p.edge_labels) else "links"
            edges.append((p.node_ids[i], p.node_ids[i + 1], lbl))
    return edges


def render_query_terminal(qres: GraphQueryResult) -> str:
    buf = io.StringIO()
    console = Console(file=buf, width=112, legacy_windows=True)
    if qres.mode == "paths":
        table = Table(title=f"Infera Query: {qres.expression} ({len(qres.matched_paths)} paths)", box=box.ASCII)
        table.add_column("Hops", width=6)
        table.add_column("Path", overflow="fold")
        table.add_column("Rules", width=22)
        for p in qres.matched_paths:
            table.add_row(str(p.hops), " -> ".join(p.addresses), ", ".join(p.rule_ids[:4]) or "-")
        console.print(table)
    else:
        table = Table(title=f"Infera Query: {qres.expression} ({len(qres.matched_nodes)} nodes)", box=box.ASCII)
        table.add_column("Role", width=13)
        table.add_column("Provider", width=11)
        table.add_column("Address", overflow="fold")
        table.add_column("Location", overflow="fold")
        for n in qres.matched_nodes:
            rlabel = "chokepoint" if n.is_chokepoint else n.role
            table.add_row(rlabel, n.provider, n.address, n.location)
        console.print(table)
    return buf.getvalue()


def render_query_json(qres: GraphQueryResult) -> str:
    return json.dumps(qres.model_dump(mode="json"), indent=2)


def render_query_mermaid(result: ScanResult, qres: GraphQueryResult) -> str:
    nids = {n.id for n in qres.matched_nodes}
    edges = _query_edges(qres) if qres.mode == "paths" else None
    return render_mermaid_diagram(result, node_ids=nids, path_edges=edges)


def render_query_dot(result: ScanResult, qres: GraphQueryResult) -> str:
    nids = {n.id for n in qres.matched_nodes}
    edges = _query_edges(qres) if qres.mode == "paths" else None
    return render_dot_diagram(result, node_ids=nids, path_edges=edges)
