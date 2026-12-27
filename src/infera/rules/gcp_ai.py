"""GCP Vertex AI security rules (INF-GCP-001 .. INF-GCP-005)."""

from __future__ import annotations

from typing import Any

from infera.graph.analyzer import is_ai_named, is_gcp_notebook_public
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import EdgeType, InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import (
    as_bool,
    as_list,
    as_str,
    unwrap_single_block,
)
from infera.parsers.tf_resolver import is_unresolved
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
        provider=meta.provider,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=node.location,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_GCP_001 = RuleMetadata(
    rule_id="INF-GCP-001",
    title="Vertex AI Workbench / Notebook Exposes Public IP",
    severity=Severity.CRITICAL,
    provider=CloudProvider.GCP,
    target_types=["google_workbench_instance", "google_notebooks_instance"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "This Vertex AI Workbench or Notebook instance does not disable public IP "
        "assignment (`disable_public_ip = true`), exposing ML development environments "
        "directly to external networks."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `disable_public_ip = true` (in `gce_setup` for Workbench v2 or top-level for Notebooks).",
            "Route access through Cloud NAT and Identity-Aware Proxy (IAP) proxy mode.",
        ],
        patch_snippet=(
            'resource "google_workbench_instance" "secure" {\n'
            "  gce_setup {\n"
            "    disable_public_ip = true\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_GCP_002 = RuleMetadata(
    rule_id="INF-GCP-002",
    title="Vertex AI Workbench Uses Default Compute Engine Service Account",
    severity=Severity.HIGH,
    provider=CloudProvider.GCP,
    target_types=["google_workbench_instance", "google_notebooks_instance"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "The notebook instance omits a custom `service_account` or uses the overly "
        "permissive default Compute Engine service account (`compute@developer.gserviceaccount.com`)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Create a dedicated least-privilege `google_service_account` for ML notebooks.",
            "Configure `gce_setup.service_accounts.email` (or `service_account`) to reference it.",
        ],
        patch_snippet=(
            'resource "google_workbench_instance" "secure" {\n'
            "  gce_setup {\n"
            "    service_accounts {\n"
            "      email = google_service_account.ml_workbench.email\n"
            "    }\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_GCP_003 = RuleMetadata(
    rule_id="INF-GCP-003",
    title="Vertex AI Endpoint or Index Missing CMEK or Private Network Peering",
    severity=Severity.HIGH,
    provider=CloudProvider.GCP,
    target_types=["google_vertex_ai_endpoint", "google_vertex_ai_index"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "This Vertex AI endpoint or vector index lacks customer-managed encryption "
        "(`encryption_spec.kms_key_name`) or private VPC peering (`network`), risking "
        "unencrypted embeddings/models and public inference exposure."
    ),
    remediation=RemediationPatch(
        steps=[
            "Attach `encryption_spec { kms_key_name = ... }` using a Cloud KMS key.",
            "Specify `network` with a private VPC peering network URI.",
        ],
        patch_snippet=(
            'resource "google_vertex_ai_endpoint" "secure" {\n'
            "  network = google_compute_network.ai_vpc.id\n"
            "  encryption_spec {\n"
            "    kms_key_name = google_kms_crypto_key.vertex.id\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_GCP_004 = RuleMetadata(
    rule_id="INF-GCP-004",
    title="AI/Model GCS Bucket Publicly Accessible or Missing Uniform Access",
    severity=Severity.CRITICAL,
    provider=CloudProvider.GCP,
    target_types=["google_storage_bucket"],
    compliance=ComplianceMapping(owasp_llm=["LLM04"], mitre_atlas=["AML.T0020"]),
    description=(
        "A GCS bucket storing AI models, weights, datasets, or RAG corpora grants "
        "public IAM access (`allUsers` / `allAuthenticatedUsers`) or does not enable "
        "`uniform_bucket_level_access = true`, enabling data poisoning or theft."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove `allUsers` and `allAuthenticatedUsers` from bucket IAM bindings.",
            "Set `uniform_bucket_level_access = true` on the bucket resource.",
        ],
        patch_snippet=(
            'resource "google_storage_bucket" "secure_rag" {\n'
            "  name                        = \"prod-rag-corpus\"\n"
            "  location                    = \"US\"\n"
            "  uniform_bucket_level_access = true\n"
            "}"
        ),
    ),
)

INF_GCP_005 = RuleMetadata(
    rule_id="INF-GCP-005",
    title="Vertex AI Workbench Missing Full Shielded VM Configuration",
    severity=Severity.MEDIUM,
    provider=CloudProvider.GCP,
    target_types=["google_workbench_instance"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "The Workbench instance omits `shielded_instance_config` or disables one or "
        "more integrity protections (`enable_secure_boot`, `enable_vtpm`, "
        "`enable_integrity_monitoring`)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enable `shielded_instance_config` with `enable_secure_boot = true`, `enable_vtpm = true`, and `enable_integrity_monitoring = true`.",
        ],
        patch_snippet=(
            'resource "google_workbench_instance" "secure" {\n'
            "  gce_setup {\n"
            "    shielded_instance_config {\n"
            "      enable_secure_boot          = true\n"
            "      enable_vtpm                 = true\n"
            "      enable_integrity_monitoring = true\n"
            "    }\n"
            "  }\n"
            "}"
        ),
    ),
)


INF_GCP_006 = RuleMetadata(
    rule_id="INF-GCP-006",
    title="Vertex AI Tensorboard or Metadata Store Missing CMEK Encryption",
    severity=Severity.HIGH,
    provider=CloudProvider.GCP,
    target_types=["google_vertex_ai_tensorboard", "google_vertex_ai_metadata_store"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Vertex AI Tensorboard or Metadata Store omits `encryption_spec.kms_key_name`, "
        "storing experiment telemetry, evaluation metrics, and lineage artifacts without "
        "customer-managed encryption keys."
    ),
    remediation=RemediationPatch(
        steps=["Configure `encryption_spec { kms_key_name = ... }` using a Cloud KMS key."],
        patch_snippet=(
            "encryption_spec {\n"
            "  kms_key_name = google_kms_crypto_key.vertex.id\n"
            "}"
        ),
    ),
)

INF_GCP_007 = RuleMetadata(
    rule_id="INF-GCP-007",
    title="Vertex AI Featurestore or Dataset Missing CMEK Encryption",
    severity=Severity.HIGH,
    provider=CloudProvider.GCP,
    target_types=["google_vertex_ai_featurestore", "google_vertex_ai_dataset"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Vertex AI Featurestore or Dataset omits `encryption_spec.kms_key_name`, "
        "leaving training datasets and ML features encrypted only with default Google-managed keys."
    ),
    remediation=RemediationPatch(
        steps=["Configure `encryption_spec { kms_key_name = ... }` using a Cloud KMS key."],
        patch_snippet=(
            "encryption_spec {\n"
            "  kms_key_name = google_kms_crypto_key.vertex.id\n"
            "}"
        ),
    ),
)


def _eval_gcp_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if is_gcp_notebook_public(node):
        return [
            _make_finding(
                INF_GCP_001,
                node,
                "disable_public_ip is false or omitted on notebook/workbench instance",
            )
        ]
    return []


def _extract_gcp_service_account(node: ResourceNode) -> str | None:
    sa = as_str(node.attributes.get("service_account"))
    if sa:
        return sa
    gce = unwrap_single_block(node.attributes.get("gce_setup"))
    if gce is not None:
        sa_list = as_list(gce.get("service_accounts"))
        for entry in sa_list:
            if isinstance(entry, dict):
                email = as_str(entry.get("email"))
                if email:
                    return email
    return None


def _eval_gcp_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    raw_sa = node.attributes.get("service_account")
    if is_unresolved(raw_sa):
        return []
    sa = _extract_gcp_service_account(node)
    if sa is None:
        return [
            _make_finding(
                INF_GCP_002,
                node,
                "custom service_account is omitted (falls back to default Compute Engine SA)",
            )
        ]
    if "compute@developer.gserviceaccount.com" in sa.lower():
        return [
            _make_finding(
                INF_GCP_002,
                node,
                f"uses default Compute Engine service account ({sa})",
            )
        ]
    return []


def _eval_gcp_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    enc = unwrap_single_block(node.attributes.get("encryption_spec"))
    if enc is None or not as_str(enc.get("kms_key_name")):
        issues.append("missing encryption_spec.kms_key_name")
    if not as_str(node.attributes.get("network")):
        issues.append("missing network (no private VPC peering)")
    if issues:
        return [_make_finding(INF_GCP_003, node, "; ".join(issues))]
    return []


def _is_ai_bucket(bucket: ResourceNode, graph: InfrastructureGraph) -> bool:
    bname = as_str(bucket.attributes.get("name")) or bucket.name
    if is_ai_named(bname) or is_ai_named(bucket.name):
        return True
    for edge in graph.incoming(bucket.id):
        src = graph.nodes.get(edge.source_id)
        if src is not None and src.resource_type.startswith(
            ("google_vertex_ai_", "google_workbench_", "google_notebooks_")
        ):
            return True
    return False


def _eval_gcp_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _is_ai_bucket(node, graph):
        return []
    issues: list[str] = []
    if as_bool(node.attributes.get("uniform_bucket_level_access"), default=False) is not True:
        issues.append("uniform_bucket_level_access is false or omitted")

    # Check linked IAM member/binding resources for public principals.
    for edge in graph.incoming(node.id, {EdgeType.ACCESSES_STORAGE}):
        src = graph.nodes.get(edge.source_id)
        if src is None or not src.resource_type.startswith("google_storage_bucket_iam_"):
            continue
        members: list[str] = [str(m) for m in as_list(src.attributes.get("member"))] + [
            str(m) for m in as_list(src.attributes.get("members"))
        ]
        for bad in ("allUsers", "allAuthenticatedUsers"):
            if any(m.strip().lower() == bad.lower() for m in members):
                issues.append(f"{src.address} grants public access to {bad}")
                break

    if issues:
        return [_make_finding(INF_GCP_004, node, "; ".join(issues))]
    return []


def _eval_gcp_005(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    gce = unwrap_single_block(node.attributes.get("gce_setup")) or {}
    raw_cfg: Any = node.attributes.get("shielded_instance_config")
    if raw_cfg is None:
        raw_cfg = gce.get("shielded_instance_config")
    cfg = unwrap_single_block(raw_cfg)
    if cfg is None:
        return [
            _make_finding(
                INF_GCP_005,
                node,
                "shielded_instance_config is missing",
            )
        ]

    disabled = [
        field
        for field in (
            "enable_secure_boot",
            "enable_vtpm",
            "enable_integrity_monitoring",
        )
        if as_bool(cfg.get(field), default=False) is not True
    ]
    if disabled:
        return [
            _make_finding(
                INF_GCP_005,
                node,
                f"shielded_instance_config missing/false: {', '.join(disabled)}",
            )
        ]
    return []


def _eval_gcp_006(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    enc = unwrap_single_block(node.attributes.get("encryption_spec"))
    if enc is None or not as_str(enc.get("kms_key_name")):
        return [_make_finding(INF_GCP_006, node, "missing encryption_spec.kms_key_name")]
    return []


def _eval_gcp_007(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    enc = unwrap_single_block(node.attributes.get("encryption_spec"))
    if enc is None or not as_str(enc.get("kms_key_name")):
        return [_make_finding(INF_GCP_007, node, "missing encryption_spec.kms_key_name")]
    return []


def register_gcp_ai_rules(registry: RuleRegistry) -> None:
    """Register all GCP Vertex AI rules (INF-GCP-001 .. INF-GCP-007)."""
    registry.register_rule(INF_GCP_001, _eval_gcp_001)
    registry.register_rule(INF_GCP_002, _eval_gcp_002)
    registry.register_rule(INF_GCP_003, _eval_gcp_003)
    registry.register_rule(INF_GCP_004, _eval_gcp_004)
    registry.register_rule(INF_GCP_005, _eval_gcp_005)
    registry.register_rule(INF_GCP_006, _eval_gcp_006)
    registry.register_rule(INF_GCP_007, _eval_gcp_007)
