"""Graph-theoretic Blast Radius scoring and Chokepoint remediation ROI analyzer."""

from __future__ import annotations

import itertools
from collections import deque

from infera.graph.analyzer import is_ai_named, is_vector_db
from infera.graph.optimizer import compute_optimal_remediation_plan
from infera.models.finding import Finding, Severity
from infera.models.graph import (
    BlastRadiusReport,
    ChokepointInsight,
    InfrastructureGraph,
    NodeRole,
    OptimalFixStep,
    RiskCurvePoint,
)
from infera.models.resource import ResourceNode

_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 12,
    Severity.HIGH: 6,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
}


def classify_node_role(node: ResourceNode, graph: InfrastructureGraph) -> NodeRole:
    """Deterministically classify a resource node as entry_point, pivot, crown_jewel, or standard."""
    rtype = node.resource_type
    name_lower = node.name.lower()

    # Crown jewels: sensitive storage, vector stores, model weights, secrets/state, admin policies.
    if rtype in {
        "aws_s3_bucket",
        "google_storage_bucket",
        "aws_opensearchserverless_collection",
        "aws_opensearch_domain",
        "aws_db_instance",
        "google_sql_database_instance",
        "azurerm_postgresql_flexible_server",
        "terraform_state",
        "terraform_backend",
        "aws_bedrockagent_knowledge_base",
        "k8s_clusterrole",
        "k8s_role",
        "agentic_mcp_server",
        "ts_mcp_server",
        "model_artifact_config",
        "model_weight_artifact",
        "secret_leak",
        "data_pipeline",
        "cross_file_secret_config",
    }:
        return NodeRole.CROWN_JEWEL
    if rtype == "pulumi_resource" and str(node.attributes.get("canonical_type", "")) in {"aws_s3_bucket", "aws_iam_role_policy", "aws_iam_policy"}:
        return NodeRole.CROWN_JEWEL
    if is_vector_db(node) and rtype != "aws_opensearchserverless_security_policy":
        return NodeRole.CROWN_JEWEL
    if rtype in {"aws_iam_role_policy", "aws_iam_policy", "iam_policy_document"} and any(
        tok in name_lower for tok in ("admin", "wildcard", "broad", "sagemaker", "bedrock", "rag", "deployer")
    ):
        return NodeRole.CROWN_JEWEL

    # Entry points: public services/ingresses, notebooks, untrusted CI workflows, exposed gateways.
    if rtype in {
        "k8s_ingress",
        "k8s_service",
        "github_actions_workflow",
        "gitlab_ci_pipeline",
        "bitbucket_pipeline",
        "prompt_template",
        "aws_sagemaker_notebook_instance",
        "google_workbench_instance",
        "google_notebooks_instance",
        "azurerm_cognitive_account",
        "azurerm_search_service",
        "aws_security_group",
    }:
        return NodeRole.ENTRY_POINT
    if rtype == "ts_ai_app" and node.attributes.get("client_secret_exposures"):
        return NodeRole.ENTRY_POINT
    if rtype == "docker_compose_service":
        ports = node.attributes.get("ports", [])
        if isinstance(ports, list) and any(
            isinstance(p, dict) and str(p.get("host_ip", "")).strip() not in {"127.0.0.1", "localhost", "::1"}
            for p in ports
        ):
            return NodeRole.ENTRY_POINT

    # Pivots: IAM roles, service accounts, MCP servers, AI gateways, Bedrock agents, workloads, code/images.
    if rtype in {
        "aws_iam_role",
        "google_service_account",
        "k8s_serviceaccount",
        "k8s_role",
        "k8s_clusterrole",
        "agentic_mcp_server",
        "agentic_gateway",
        "aws_bedrockagent_agent",
        "k8s_deployment",
        "k8s_statefulset",
        "k8s_pod",
        "python_ai_app",
        "python_agent_tool",
        "python_model_loader",
        "dockerfile_image",
        "ts_ai_app",
        "aws_instance",
        "aws_launch_template",
        "k8s_networkpolicy",
        "agent_config",
        "pulumi_resource",
        "kustomize_overlay",
        "cross_file_taint",
    }:
        return NodeRole.PIVOT

    return NodeRole.STANDARD


def _score_to_grade(score: int) -> str:
    if score >= 80:
        return "F"
    if score >= 60:
        return "D"
    if score >= 40:
        return "C"
    if score >= 20:
        return "B"
    return "A"


def _compute_downstream_crown_jewels(
    start_id: str,
    graph: InfrastructureGraph,
    roles: dict[str, NodeRole],
    chain_adj: dict[str, set[str]] | None = None,
) -> int:
    """Count transitively reachable crown jewels (or critical chain assets) from `start_id`."""
    visited: set[str] = {start_id}
    queue: deque[str] = deque([start_id])
    reached = 0
    while queue:
        cur = queue.popleft()
        neighbors = [e.target_id for e in graph.outgoing(cur)]
        if chain_adj is not None:
            neighbors.extend(chain_adj.get(cur, ()))
        for nxt in neighbors:
            if nxt in visited:
                continue
            visited.add(nxt)
            if roles.get(nxt) is NodeRole.CROWN_JEWEL:
                reached += 1
            queue.append(nxt)
    if reached == 0 and chain_adj and chain_adj.get(start_id):
        # High-impact chokepoint on an active chain without a typed storage jewel still impacts downstream nodes.
        reached = sum(1 for nid in visited if nid != start_id and roles.get(nid) in {NodeRole.PIVOT, NodeRole.CROWN_JEWEL})
    return reached


def analyze_blast_radius(
    graph: InfrastructureGraph,
    findings: list[Finding],
    *,
    _compute_optimization: bool = True,
) -> BlastRadiusReport:
    """Compute Blast Radius Score (0-100) and top Chokepoint remediation ROI insights."""
    active = [f for f in findings if not f.suppressed and not f.baselined]
    chains = [f for f in active if f.rule_id.startswith("INF-CHN-")]

    roles: dict[str, NodeRole] = {
        node.id: classify_node_role(node, graph) for node in graph.nodes.values()
    }
    addr_to_node: dict[str, ResourceNode] = {n.address: n for n in graph.nodes.values()}

    # Combine graph edges with directed attack-chain hops for transitive downstream impact.
    chain_adj: dict[str, set[str]] = {}
    for ch in chains:
        resolved_ids = [
            addr_to_node[a].id for a in ch.chain_nodes if a in addr_to_node
        ]
        for u, v in itertools.pairwise(resolved_ids):
            if u != v:
                chain_adj.setdefault(u, set()).add(v)

    downstream_impact: dict[str, int] = {
        node_id: _compute_downstream_crown_jewels(node_id, graph, roles, chain_adj)
        for node_id in graph.nodes
    }

    entry_count = sum(1 for r in roles.values() if r is NodeRole.ENTRY_POINT)
    pivot_count = sum(1 for r in roles.values() if r is NodeRole.PIVOT)
    crown_count = sum(1 for r in roles.values() if r is NodeRole.CROWN_JEWEL)

    # Deterministic 0-100 blast radius score combining finding weights, chain count, hop depth, and jewel reach.
    if not active:
        return BlastRadiusReport(
            score=0,
            grade="A",
            total_chains=0,
            entry_point_count=entry_count,
            pivot_count=pivot_count,
            crown_jewel_count=crown_count,
            node_roles=roles,
            downstream_impact=downstream_impact,
            chokepoints=[],
        )

    sev_raw = sum(_SEVERITY_WEIGHT[f.severity] for f in active)
    chain_bonus = len(chains) * 10
    hop_bonus = sum(max(0, len(c.chain_nodes) - 1) * 3 for c in chains)
    jewel_bonus = sum(
        min(3, downstream_impact.get(c.resource_id, 0)) * 3 for c in chains
    )
    ai_bonus = sum(
        2 for n in graph.nodes.values() if is_ai_named(n.name) and roles.get(n.id) is NodeRole.CROWN_JEWEL
    )
    score = min(100, round(min(45, sev_raw * 0.5) + min(35, chain_bonus) + min(12, hop_bonus) + min(8, jewel_bonus + ai_bonus)))
    if chains and score < 40:
        score = min(100, 40 + len(chains) * 6)

    # Greedy minimum-hitting-set chokepoint prioritization over distinct attack chains.
    total_chains = len(chains)
    chokepoints: list[ChokepointInsight] = []
    if total_chains > 0:
        chain_sets: list[set[str]] = [
            set(c.chain_nodes) for c in chains if c.chain_nodes
        ]
        # Count raw frequency across all chains (for ROI even if nodes overlap).
        raw_freq: dict[str, int] = {}
        for cset in chain_sets:
            for addr in cset:
                raw_freq[addr] = raw_freq.get(addr, 0) + 1

        uncovered = list(range(len(chain_sets)))
        chosen: set[str] = set()
        for _ in range(min(5, len(raw_freq))):
            if not uncovered:
                break
            best_addr = ""
            best_hits = 0
            best_role_priority = -1
            for addr, _freq in sorted(raw_freq.items()):
                if addr in chosen:
                    continue
                hits = sum(1 for idx in uncovered if addr in chain_sets[idx])
                node_obj = addr_to_node.get(addr)
                node_role = roles.get(node_obj.id, NodeRole.STANDARD) if node_obj else NodeRole.STANDARD
                # Prefer pivot/entry nodes on ties since fixing one breaks the entire path cleanly.
                prio = 2 if node_role is NodeRole.PIVOT else (1 if node_role is NodeRole.ENTRY_POINT else 0)
                if hits > best_hits or (hits == best_hits and prio > best_role_priority):
                    best_addr = addr
                    best_hits = hits
                    best_role_priority = prio
            if not best_addr or best_hits == 0:
                break
            chosen.add(best_addr)
            total_for_node = raw_freq[best_addr]
            reduction_pct = round((total_for_node / total_chains) * 100.0, 1)
            node_obj = addr_to_node.get(best_addr)
            node_id = node_obj.id if node_obj else best_addr
            node_role = roles.get(node_id, NodeRole.STANDARD)
            ds_jewels = downstream_impact.get(node_id, 0)
            chokepoints.append(
                ChokepointInsight(
                    node_id=node_id,
                    node_address=best_addr,
                    node_role=node_role,
                    chains_broken=total_for_node,
                    total_chains=total_chains,
                    reduction_pct=reduction_pct,
                    downstream_crown_jewels=ds_jewels,
                    summary=(
                        f"Fixing {best_addr} breaks {total_for_node} of {total_chains} "
                        f"attack chains ({reduction_pct:.0f}% attack-path reduction)"
                    ),
                )
            )
            uncovered = [idx for idx in uncovered if best_addr not in chain_sets[idx]]

    optimal_plan: list[OptimalFixStep] = []
    risk_curve: list[RiskCurvePoint] = []
    bc: dict[str, float] = {}
    dominators: dict[str, list[str]] = {}
    if _compute_optimization:
        optimal_plan, risk_curve, bc, dominators = compute_optimal_remediation_plan(
            graph,
            findings,
            roles,
            downstream_impact,
            base_score=score,
            base_grade=_score_to_grade(score),
            scorer=lambda g, fl: analyze_blast_radius(g, fl, _compute_optimization=False),
            max_k=5,
        )

    return BlastRadiusReport(
        score=score,
        grade=_score_to_grade(score),
        total_chains=total_chains,
        entry_point_count=entry_count,
        pivot_count=pivot_count,
        crown_jewel_count=crown_count,
        node_roles=roles,
        downstream_impact=downstream_impact,
        chokepoints=chokepoints,
        optimal_plan=optimal_plan,
        risk_curve=risk_curve,
        betweenness_centrality=bc,
        dominators=dominators,
    )
