"""Offline network reachability, NetworkPolicy, SG/Firewall, IMDSv1 & lateral movement engine."""

from __future__ import annotations

from typing import Any

from infera.graph.analyzer import (
    is_ai_named,
    is_llm_runtime,
    is_publicly_exposed_workload,
    is_vector_db,
)
from infera.models.graph import EdgeType, InfrastructureGraph, ResourceEdge
from infera.models.resource import ResourceNode
from infera.parsers.hcl_normalizer import as_bool, as_list, as_str, unwrap_single_block

AI_SENSITIVE_PORTS = frozenset({11434, 8000, 8265, 6333, 6334, 19530, 5432, 9200, 8888, 7860, 5000})
_PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0", "*"})


def _port_range_hits_ai(from_port: Any, to_port: Any) -> list[int]:
    try:
        fp = int(from_port)
        tp = int(to_port)
    except (TypeError, ValueError):
        return []
    if fp == 0 and tp in {0, 65535}:
        return sorted(AI_SENSITIVE_PORTS)
    if fp == -1 or tp == -1:
        return []
    lo, hi = min(fp, tp), max(fp, tp)
    return [p for p in sorted(AI_SENSITIVE_PORTS) if lo <= p <= hi]


def find_open_ai_ingress_ports(node: ResourceNode) -> list[int]:
    """Return AI/Vector/DB ports exposed to 0.0.0.0/0 or ::/0 on a cloud SG/Firewall/NSG."""
    rtype = node.resource_type
    hits: set[int] = set()

    if rtype == "aws_security_group":
        for rule in as_list(node.attributes.get("ingress")):
            if not isinstance(rule, dict):
                continue
            cidrs = [str(c).strip() for c in as_list(rule.get("cidr_blocks"))] + [
                str(c).strip() for c in as_list(rule.get("ipv6_cidr_blocks"))
            ]
            if not any(c in _PUBLIC_CIDRS for c in cidrs):
                continue
            proto = str(rule.get("protocol", "")).lower()
            if proto in {"-1", "all"}:
                hits.update(AI_SENSITIVE_PORTS)
            else:
                hits.update(_port_range_hits_ai(rule.get("from_port"), rule.get("to_port")))

    elif rtype == "aws_security_group_rule":
        rule_type = str(node.attributes.get("type", "")).lower()
        if rule_type == "ingress":
            cidrs = [str(c).strip() for c in as_list(node.attributes.get("cidr_blocks"))] + [
                str(c).strip() for c in as_list(node.attributes.get("ipv6_cidr_blocks"))
            ]
            if any(c in _PUBLIC_CIDRS for c in cidrs):
                proto = str(node.attributes.get("protocol", "")).lower()
                if proto in {"-1", "all"}:
                    hits.update(AI_SENSITIVE_PORTS)
                else:
                    hits.update(
                        _port_range_hits_ai(
                            node.attributes.get("from_port"),
                            node.attributes.get("to_port"),
                        )
                    )

    elif rtype == "google_compute_firewall":
        direction = str(node.attributes.get("direction", "INGRESS")).upper()
        ranges = [str(c).strip() for c in as_list(node.attributes.get("source_ranges"))]
        if direction == "INGRESS" and any(c in _PUBLIC_CIDRS for c in ranges):
            for allow in as_list(node.attributes.get("allow")):
                if not isinstance(allow, dict):
                    continue
                ports = as_list(allow.get("ports"))
                if not ports:
                    hits.update(AI_SENSITIVE_PORTS)
                    continue
                for pr in ports:
                    s = str(pr).strip()
                    if "-" in s:
                        a, b = s.split("-", 1)
                        hits.update(_port_range_hits_ai(a, b))
                    elif s.isdigit():
                        hits.update(_port_range_hits_ai(s, s))

    elif rtype == "azurerm_network_security_group":
        for rule in as_list(node.attributes.get("security_rule")):
            if not isinstance(rule, dict):
                continue
            if str(rule.get("direction", "")).lower() != "inbound":
                continue
            if str(rule.get("access", "")).lower() != "allow":
                continue
            src = str(rule.get("source_address_prefix", "")).strip()
            srcs = [str(c).strip() for c in as_list(rule.get("source_address_prefixes"))]
            if src not in _PUBLIC_CIDRS and not any(c in _PUBLIC_CIDRS for c in srcs):
                continue
            dp = str(rule.get("destination_port_range", "")).strip()
            if dp == "*":
                hits.update(AI_SENSITIVE_PORTS)
            elif "-" in dp:
                a, b = dp.split("-", 1)
                hits.update(_port_range_hits_ai(a, b))
            elif dp.isdigit():
                hits.update(_port_range_hits_ai(dp, dp))

    return sorted(hits)


def _namespace_policies(graph: InfrastructureGraph) -> dict[str, list[ResourceNode]]:
    by_ns: dict[str, list[ResourceNode]] = {}
    for np in graph.get_by_type("k8s_networkpolicy"):
        ns = str(np.metadata.get("namespace", "default"))
        by_ns.setdefault(ns, []).append(np)
    return by_ns


def _is_default_deny_ingress(np: ResourceNode) -> bool:
    spec = np.attributes.get("spec", {})
    if not isinstance(spec, dict):
        return False
    pod_sel = spec.get("podSelector")
    if (
        pod_sel not in ({}, None)
        and isinstance(pod_sel, dict)
        and (pod_sel.get("matchLabels") or pod_sel.get("matchExpressions"))
    ):
        return False
    ptypes = [str(p).lower() for p in as_list(spec.get("policyTypes"))]
    has_ingress_type = (not ptypes) or ("ingress" in ptypes)
    ing_rules = spec.get("ingress")
    return has_ingress_type and (ing_rules is None or ing_rules == [])


def _is_default_deny_egress(np: ResourceNode) -> bool:
    spec = np.attributes.get("spec", {})
    if not isinstance(spec, dict):
        return False
    pod_sel = spec.get("podSelector")
    if (
        pod_sel not in ({}, None)
        and isinstance(pod_sel, dict)
        and (pod_sel.get("matchLabels") or pod_sel.get("matchExpressions"))
    ):
        return False
    ptypes = [str(p).lower() for p in as_list(spec.get("policyTypes"))]
    if "egress" not in ptypes:
        return False
    eg_rules = spec.get("egress")
    return eg_rules is None or eg_rules == []


def namespace_has_default_deny_ingress(ns: str, graph: InfrastructureGraph) -> bool:
    return any(_is_default_deny_ingress(np) for np in _namespace_policies(graph).get(ns, []))


def namespace_has_default_deny_egress(ns: str, graph: InfrastructureGraph) -> bool:
    return any(_is_default_deny_egress(np) for np in _namespace_policies(graph).get(ns, []))


def has_unrestricted_sg_egress(node: ResourceNode) -> bool:
    if node.resource_type == "aws_security_group":
        for rule in as_list(node.attributes.get("egress")):
            if not isinstance(rule, dict):
                continue
            cidrs = [str(c).strip() for c in as_list(rule.get("cidr_blocks"))] + [
                str(c).strip() for c in as_list(rule.get("ipv6_cidr_blocks"))
            ]
            if any(c in _PUBLIC_CIDRS for c in cidrs):
                return True
    elif node.resource_type == "aws_security_group_rule" and str(node.attributes.get("type", "")).lower() == "egress":
        cidrs = [str(c).strip() for c in as_list(node.attributes.get("cidr_blocks"))]
        return any(c in _PUBLIC_CIDRS for c in cidrs)
    return False


def is_imdsv1_allowed(node: ResourceNode) -> bool:
    """Return True if an EC2 instance or launch template does not require IMDSv2."""
    if node.resource_type not in {"aws_instance", "aws_launch_template"}:
        return False
    meta = unwrap_single_block(node.attributes.get("metadata_options"))
    if not isinstance(meta, dict) or not meta:
        return True
    http_tokens = (as_str(meta.get("http_tokens")) or "").strip().lower()
    return http_tokens != "required"


def is_public_rag_database(node: ResourceNode) -> tuple[bool, str]:
    """Detect managed RAG/Vector databases configured as publicly accessible."""
    rtype = node.resource_type
    if rtype == "aws_db_instance":
        if as_bool(node.attributes.get("publicly_accessible")) is True:
            return (True, "publicly_accessible = true on RDS instance")
    elif rtype == "aws_opensearch_domain":
        vpc = unwrap_single_block(node.attributes.get("vpc_options"))
        if not isinstance(vpc, dict) or not vpc.get("subnet_ids"):
            return (True, "OpenSearch domain lacks vpc_options (public endpoint)")
    elif rtype == "google_sql_database_instance":
        settings = unwrap_single_block(node.attributes.get("settings"))
        ip_cfg = unwrap_single_block(settings.get("ip_configuration")) if isinstance(settings, dict) else {}
        if isinstance(ip_cfg, dict) and as_bool(ip_cfg.get("ipv4_enabled"), default=True) is True:
            return (True, "Cloud SQL ipv4_enabled is true or omitted")
    elif (
        rtype == "azurerm_postgresql_flexible_server"
        and as_bool(node.attributes.get("public_network_access_enabled"), default=True) is True
    ):
        return (True, "Azure PostgreSQL public_network_access_enabled is true or omitted")
    return (False, "")


def annotate_network_reachability(graph: InfrastructureGraph) -> dict[str, Any]:
    """Add `LATERAL_MOVEMENT` and `NETWORK_EXPOSES` edges based on NetworkPolicy and SG analysis."""
    lateral_edges = 0
    exposure_edges = 0

    # K8s lateral movement in namespaces without default-deny ingress NetworkPolicy
    k8s_workloads = graph.get_by_type("k8s_deployment", "k8s_pod", "k8s_statefulset", "k8s_daemonset")
    by_ns: dict[str, list[ResourceNode]] = {}
    for wl in k8s_workloads:
        ns = str(wl.metadata.get("namespace", "default"))
        by_ns.setdefault(ns, []).append(wl)

    for ns, wls in by_ns.items():
        if namespace_has_default_deny_ingress(ns, graph):
            continue
        exposed_wls = [w for w in wls if is_publicly_exposed_workload(w, graph)[0]]
        internal_ai = [
            w for w in wls if is_vector_db(w) or is_llm_runtime(w) or is_ai_named(w.name)
        ]
        for src in exposed_wls:
            for tgt in internal_ai:
                if src.id == tgt.id:
                    continue
                graph.add_edge(
                    ResourceEdge(
                        source_id=src.id,
                        target_id=tgt.id,
                        edge_type=EdgeType.LATERAL_MOVEMENT,
                        label="no default-deny NetworkPolicy",
                    )
                )
                lateral_edges += 1

    # Cloud Security Group -> compute / DB exposure edges
    for sg in graph.get_by_type("aws_security_group", "google_compute_firewall", "azurerm_network_security_group"):
        open_ports = find_open_ai_ingress_ports(sg)
        if not open_ports:
            continue
        scope = str(sg.metadata.get("scope", "."))
        for node in list(graph.nodes.values()):
            if node.id == sg.id or str(node.metadata.get("scope", ".")) != scope:
                continue
            if node.resource_type in {
                "aws_instance",
                "aws_db_instance",
                "aws_opensearch_domain",
                "aws_sagemaker_notebook_instance",
            } and (sg.address in node.references or is_public_rag_database(node)[0]):
                graph.add_edge(
                    ResourceEdge(
                        source_id=sg.id,
                        target_id=node.id,
                        edge_type=EdgeType.NETWORK_EXPOSES,
                        label=f"0.0.0.0/0 ports {open_ports[:3]}",
                    )
                )
                exposure_edges += 1

    return {"lateral_edges": lateral_edges, "exposure_edges": exposure_edges}
