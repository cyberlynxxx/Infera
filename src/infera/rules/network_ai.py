"""Network reachability, NetworkPolicy, IMDSv1 & public RAG DB rules (INF-NET-001 .. INF-NET-005)."""

from __future__ import annotations

from infera.graph.analyzer import is_ai_named, is_llm_runtime, is_vector_db
from infera.graph.network_reachability import (
    find_open_ai_ingress_ports,
    has_unrestricted_sg_egress,
    is_imdsv1_allowed,
    is_public_rag_database,
    namespace_has_default_deny_egress,
    namespace_has_default_deny_ingress,
)
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.rules.registry import RuleRegistry


def _make_finding(meta: RuleMetadata, node: ResourceNode, evidence: str) -> Finding:
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        provider=node.provider,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=node.location,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_NET_001 = RuleMetadata(
    rule_id="INF-NET-001",
    title="Cloud Firewall/SG Exposes AI or Vector DB Ports to 0.0.0.0/0",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "aws_security_group",
        "aws_security_group_rule",
        "google_compute_firewall",
        "azurerm_network_security_group",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A cloud Security Group, Firewall rule, or NSG allows inbound internet traffic "
        "(`0.0.0.0/0` or `::/0`) to sensitive AI, MLOps, Vector DB, or database ports."
    ),
    remediation=RemediationPatch(
        steps=[
            "Restrict ingress CIDRs to private VPC subnets or authenticated bastion/gateway security groups.",
        ],
        patch_snippet='cidr_blocks = ["10.0.0.0/16"]',
    ),
)

INF_NET_002 = RuleMetadata(
    rule_id="INF-NET-002",
    title="Kubernetes AI Namespace Missing Default-Deny Ingress NetworkPolicy",
    severity=Severity.HIGH,
    provider=CloudProvider.KUBERNETES,
    target_types=["k8s_deployment", "k8s_statefulset"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "An AI, LLM, or Vector DB workload runs in a Kubernetes namespace without a default-deny "
        "ingress `NetworkPolicy`, permitting unrestricted pod-to-pod lateral movement."
    ),
    remediation=RemediationPatch(
        steps=[
            "Apply a namespace default-deny ingress `NetworkPolicy` and explicitly allow only required service pairs.",
        ],
        patch_snippet=(
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            "  name: default-deny-ingress\n"
            "spec:\n"
            "  podSelector: {}\n"
            "  policyTypes: [Ingress]"
        ),
    ),
)

INF_NET_003 = RuleMetadata(
    rule_id="INF-NET-003",
    title="AI Workload Permits Unrestricted Outbound Egress",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["k8s_deployment", "k8s_statefulset", "aws_security_group", "aws_security_group_rule"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "An AI agent or inference workload runs without egress `NetworkPolicy` controls or with "
        "an open `0.0.0.0/0` egress security group, enabling prompt-injection data exfiltration."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enforce a default-deny egress `NetworkPolicy` or restricted SG egress allowing only approved destinations.",
        ],
        patch_snippet=(
            "spec:\n"
            "  podSelector: {}\n"
            "  policyTypes: [Egress]"
        ),
    ),
)

INF_NET_004 = RuleMetadata(
    rule_id="INF-NET-004",
    title="Cloud Compute Instance Allows IMDSv1 (SSRF Credential Theft Risk)",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_instance", "aws_launch_template"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0025"]),
    description=(
        "An EC2 instance or launch template omits `metadata_options.http_tokens = \"required\"` "
        "(allowing IMDSv1), letting any SSRF vulnerability steal instance IAM credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Require IMDSv2 by setting `metadata_options { http_tokens = \"required\" }`.",
        ],
        patch_snippet=(
            "metadata_options {\n"
            '  http_endpoint = "enabled"\n'
            '  http_tokens   = "required"\n'
            "}"
        ),
    ),
)

INF_NET_005 = RuleMetadata(
    rule_id="INF-NET-005",
    title="Managed RAG or Vector Database Is Publicly Accessible",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=[
        "aws_db_instance",
        "aws_opensearch_domain",
        "google_sql_database_instance",
        "azurerm_postgresql_flexible_server",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "A managed relational/pgvector or OpenSearch database backing AI/RAG workloads is "
        "exposed to public internet routing instead of private VPC/endpoint isolation."
    ),
    remediation=RemediationPatch(
        steps=[
            "Disable public accessibility and attach private VPC subnets / private endpoints.",
        ],
        patch_snippet="publicly_accessible = false",
    ),
)


def _eval_net_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    ports = find_open_ai_ingress_ports(node)
    if not ports:
        return []
    return [_make_finding(INF_NET_001, node, f"0.0.0.0/0 or ::/0 ingress allows AI/DB port(s): {ports}")]


def _eval_net_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not (is_llm_runtime(node) or is_vector_db(node) or is_ai_named(node.name)):
        return []
    ns = str(node.metadata.get("namespace", "default"))
    if namespace_has_default_deny_ingress(ns, graph):
        return []
    return [
        _make_finding(
            INF_NET_002,
            node,
            f"namespace '{ns}' lacks a default-deny ingress NetworkPolicy",
        )
    ]


def _eval_net_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if node.resource_type in {"aws_security_group", "aws_security_group_rule"}:
        if has_unrestricted_sg_egress(node):
            return [_make_finding(INF_NET_003, node, "security group permits unrestricted 0.0.0.0/0 egress")]
        return []
    if not (is_llm_runtime(node) or is_vector_db(node) or is_ai_named(node.name)):
        return []
    ns = str(node.metadata.get("namespace", "default"))
    if namespace_has_default_deny_egress(ns, graph):
        return []
    return [
        _make_finding(
            INF_NET_003,
            node,
            f"namespace '{ns}' lacks a default-deny egress NetworkPolicy",
        )
    ]


def _eval_net_004(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    if not is_imdsv1_allowed(node):
        return []
    return [_make_finding(INF_NET_004, node, "metadata_options.http_tokens is not set to 'required' (IMDSv1 allowed)")]


def _eval_net_005(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    is_pub, reason = is_public_rag_database(node)
    if not is_pub:
        return []
    return [_make_finding(INF_NET_005, node, reason)]


def register_network_ai_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_NET_001, _eval_net_001)
    registry.register_rule(INF_NET_002, _eval_net_002)
    registry.register_rule(INF_NET_003, _eval_net_003)
    registry.register_rule(INF_NET_004, _eval_net_004)
    registry.register_rule(INF_NET_005, _eval_net_005)
