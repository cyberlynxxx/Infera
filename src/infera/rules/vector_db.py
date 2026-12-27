"""Vector Database security rules (INF-VDB-001 .. INF-VDB-003)."""

from __future__ import annotations

from infera.graph.analyzer import (
    is_publicly_exposed_workload,
    is_vector_db,
    is_vector_db_unauthenticated,
    is_vector_db_without_tls,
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
from infera.parsers.hcl_normalizer import as_list, as_str, parse_embedded_policy_doc
from infera.rules.registry import RuleRegistry


def _make_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
) -> Finding:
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


INF_VDB_001 = RuleMetadata(
    rule_id="INF-VDB-001",
    title="Vector Database Publicly Exposed Without Authentication",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "A vector database (Qdrant, Milvus, Weaviate, Chroma, or pgvector) is exposed "
        "to an external network interface (`0.0.0.0` or LoadBalancer/NodePort) with "
        "authentication disabled or missing, enabling RAG corpus theft or poisoning."
    ),
    remediation=RemediationPatch(
        steps=[
            "Restrict network binding to `127.0.0.1` or `ClusterIP` internal networks.",
            "Enable API key/RBAC authentication (e.g., `QDRANT__SERVICE__API_KEY`, `AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false`, `CHROMA_SERVER_AUTH_CREDENTIALS`).",
        ],
        patch_snippet=(
            "ports:\n"
            '  - "127.0.0.1:6333:6333"\n'
            "environment:\n"
            "  QDRANT__SERVICE__API_KEY: ${QDRANT_API_KEY}\n"
            '  QDRANT__SERVICE__ENABLE_TLS: "true"'
        ),
    ),
)

INF_VDB_002 = RuleMetadata(
    rule_id="INF-VDB-002",
    title="OpenSearch Serverless Security Policy Allows Public Access or Lacks KMS Key",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_opensearchserverless_security_policy"],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0025"]),
    description=(
        "This OpenSearch Serverless security policy either enables public network "
        "access (`AllowFromPublic: true`) or configures encryption without a "
        "customer-managed KMS key (`AWSOwnedKey: true` or missing `KmsARN`)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `AllowFromPublic: false` and attach `SourceVPCEs` for private VPC access.",
            "Set `AWSOwnedKey: false` and specify `KmsARN` with a customer-managed KMS key.",
        ],
        patch_snippet=(
            'resource "aws_opensearchserverless_security_policy" "secure_net" {\n'
            '  type = "network"\n'
            "  policy = jsonencode([{\n"
            '    Rules           = [{ ResourceType = "collection", Resource = ["collection/rag"] }]\n'
            "    AllowFromPublic = false\n"
            "    SourceVPCEs     = [aws_vpc_endpoint.aoss.id]\n"
            "  }])\n"
            "}"
        ),
    ),
)

INF_VDB_003 = RuleMetadata(
    rule_id="INF-VDB-003",
    title="Vector Database Running Without TLS Encryption in Transit",
    severity=Severity.MEDIUM,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "This vector database service does not enable TLS (`QDRANT__SERVICE__ENABLE_TLS`, "
        "Milvus `COMMON_SECURITY_TLSMODE`, Weaviate cert config, or Postgres `ssl=on`), "
        "transmitting RAG documents and embeddings in cleartext."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enable TLS on the vector database service and mount valid server certificates.",
            "Require HTTPS/gRPC-TLS clients from RAG orchestrators.",
        ],
        patch_snippet=(
            "environment:\n"
            '  QDRANT__SERVICE__ENABLE_TLS: "true"\n'
            "  QDRANT__TLS__CERT: /etc/qdrant/tls/cert.pem\n"
            "  QDRANT__TLS__KEY: /etc/qdrant/tls/key.pem"
        ),
    ),
)


def _eval_vdb_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not is_vector_db(node):
        return []
    exposed, exp_ev = is_publicly_exposed_workload(node, graph)
    if not exposed:
        return []
    unauth, auth_ev = is_vector_db_unauthenticated(node)
    if not unauth:
        return []
    return [_make_finding(INF_VDB_001, node, f"{exp_ev}; {auth_ev}")]


def _eval_vdb_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    policy_type = (as_str(node.attributes.get("type")) or "").lower()
    raw_policy = node.attributes.get("policy")
    issues: list[str] = []

    parsed_items: list[dict[str, object]] = []
    if isinstance(raw_policy, list):
        parsed_items = [x for x in raw_policy if isinstance(x, dict)]
    elif isinstance(raw_policy, dict):
        parsed_items = [raw_policy]
    elif isinstance(raw_policy, str):
        doc = parse_embedded_policy_doc(raw_policy)
        if doc is not None:
            parsed_items = [doc]
        else:
            import json

            stripped = raw_policy.strip()
            if stripped.startswith("["):
                try:
                    loaded = json.loads(stripped)
                    if isinstance(loaded, list):
                        parsed_items = [x for x in loaded if isinstance(x, dict)]
                except json.JSONDecodeError:
                    pass

    if policy_type == "network":
        for item in parsed_items:
            if item.get("AllowFromPublic") is True:
                issues.append("AllowFromPublic is true in OpenSearch Serverless network policy")
        if not issues and isinstance(raw_policy, str) and '"AllowFromPublic": true' in raw_policy.replace(":true", ": true"):
            issues.append("AllowFromPublic is true in OpenSearch Serverless network policy")
    elif policy_type == "encryption":
        if not parsed_items:
            issues.append("encryption policy document could not be verified for KMS key")
        for item in parsed_items:
            if item.get("AWSOwnedKey") is True:
                issues.append("encryption policy uses AWSOwnedKey: true instead of customer-managed KMS")
            elif not item.get("KmsARN"):
                issues.append("encryption policy missing KmsARN")
    elif parsed_items:
        for item in parsed_items:
            if item.get("AllowFromPublic") is True:
                issues.append("AllowFromPublic is true")
            if item.get("AWSOwnedKey") is True:
                issues.append("AWSOwnedKey is true")

    # Handle case where `policy` is a list of rules nested inside parsed dict.
    for item in parsed_items:
        for nested in as_list(item.get("Rules")):
            if isinstance(nested, dict) and nested.get("AllowFromPublic") is True:
                issues.append("AllowFromPublic is true in rule")

    if issues:
        return [_make_finding(INF_VDB_002, node, "; ".join(dict.fromkeys(issues)))]
    return []


def _eval_vdb_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not is_vector_db(node):
        return []
    no_tls, ev = is_vector_db_without_tls(node)
    if no_tls:
        return [_make_finding(INF_VDB_003, node, ev)]
    return []


def register_vector_db_rules(registry: RuleRegistry) -> None:
    """Register all Vector Database security rules (INF-VDB-001 .. INF-VDB-003)."""
    registry.register_rule(INF_VDB_001, _eval_vdb_001)
    registry.register_rule(INF_VDB_002, _eval_vdb_002)
    registry.register_rule(INF_VDB_003, _eval_vdb_003)
