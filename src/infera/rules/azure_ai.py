"""Azure OpenAI & AI Services security rules (INF-AZR-001 .. INF-AZR-005)."""

from __future__ import annotations

from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import (
    as_bool,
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


def _is_azure_ai_cognitive_kind(node: ResourceNode) -> bool:
    kind = (as_str(node.attributes.get("kind")) or "").lower()
    return kind in {"openai", "aiservices", "cognitiveservices"}


INF_AZR_001 = RuleMetadata(
    rule_id="INF-AZR-001",
    title="Azure OpenAI / AI Services Public Network Access Unrestricted",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_cognitive_account"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "This Azure OpenAI or AI Services account permits public network access "
        "(`public_network_access_enabled` is true or omitted) without setting "
        "`network_acls.default_action = \"Deny\"`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `public_network_access_enabled = false` and deploy a Private Endpoint.",
            "Configure `network_acls { default_action = \"Deny\" }` as defense in depth.",
        ],
        patch_snippet=(
            'resource "azurerm_cognitive_account" "secure_openai" {\n'
            "  public_network_access_enabled = false\n"
            "  network_acls {\n"
            '    default_action = "Deny"\n'
            "  }\n"
            "}"
        ),
    ),
)

INF_AZR_002 = RuleMetadata(
    rule_id="INF-AZR-002",
    title="Azure AI Service Allows Local Static API Key Authentication",
    severity=Severity.HIGH,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_cognitive_account"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "Local API key authentication (`local_auth_enabled`) is true or omitted on this "
        "Azure Cognitive/OpenAI account, allowing static shared keys instead of enforcing "
        "Microsoft Entra ID and Managed Identities."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `local_auth_enabled = false` to disable static API keys.",
            "Grant Cognitive Services OpenAI User RBAC roles to Managed Identities.",
        ],
        patch_snippet=(
            'resource "azurerm_cognitive_account" "secure_openai" {\n'
            "  local_auth_enabled = false\n"
            "}"
        ),
    ),
)

INF_AZR_003 = RuleMetadata(
    rule_id="INF-AZR-003",
    title="Azure OpenAI or ML Workspace Missing Customer-Managed Key Encryption",
    severity=Severity.HIGH,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_cognitive_account", "azurerm_machine_learning_workspace"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "This Azure OpenAI account or Machine Learning workspace lacks a customer-managed "
        "key (`customer_managed_key` or `encryption`) configuration for fine-tuned models "
        "and inference data."
    ),
    remediation=RemediationPatch(
        steps=[
            "Configure `customer_managed_key` (Cognitive Account) or `encryption` (ML Workspace) backed by Azure Key Vault.",
        ],
        patch_snippet=(
            'resource "azurerm_cognitive_account" "secure_openai" {\n'
            "  customer_managed_key {\n"
            "    key_vault_key_id   = azurerm_key_vault_key.ai.id\n"
            "    identity_client_id = azurerm_user_assigned_identity.ai.client_id\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AZR_004 = RuleMetadata(
    rule_id="INF-AZR-004",
    title="Azure ML Workspace Exposed Publicly or Missing HBI / Isolated Image Build",
    severity=Severity.HIGH,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_machine_learning_workspace"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0040"]),
    description=(
        "This Azure Machine Learning workspace leaves `public_network_access_enabled = true` "
        "(or omitted), omits `high_business_impact = true`, or lacks an isolated "
        "`image_build_compute_name`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `public_network_access_enabled = false`.",
            "Set `high_business_impact = true` to reduce diagnostic data retention.",
            "Configure `image_build_compute_name` to run container builds on isolated private compute.",
        ],
        patch_snippet=(
            'resource "azurerm_machine_learning_workspace" "secure" {\n'
            "  public_network_access_enabled = false\n"
            "  high_business_impact          = true\n"
            '  image_build_compute_name      = "private-build-compute"\n'
            "}"
        ),
    ),
)

INF_AZR_005 = RuleMetadata(
    rule_id="INF-AZR-005",
    title="Azure OpenAI / AI Services Outbound Network Access Unrestricted",
    severity=Severity.MEDIUM,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_cognitive_account"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "`outbound_network_access_restricted` is false or omitted on this Azure AI account, "
        "allowing unrestricted outbound egress that increases data exfiltration risk."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `outbound_network_access_restricted = true`.",
            "Allowlist only required FQDNs via `fqdns` if external calls are mandatory.",
        ],
        patch_snippet=(
            'resource "azurerm_cognitive_account" "secure_openai" {\n'
            "  outbound_network_access_restricted = true\n"
            "}"
        ),
    ),
)


INF_AZR_006 = RuleMetadata(
    rule_id="INF-AZR-006",
    title="Azure AI Search (RAG) Public Network Access or Static Admin Keys Enabled",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_search_service"],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "An Azure AI Search service used for RAG indexing permits public network access "
        "(`public_network_access_enabled`) or static local admin key authentication "
        "(`local_authentication_enabled`), exposing enterprise vector indexes."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `public_network_access_enabled = false` and attach a Private Endpoint.",
            "Set `local_authentication_enabled = false` to enforce Microsoft Entra ID RBAC.",
        ],
        patch_snippet=(
            'resource "azurerm_search_service" "secure_rag" {\n'
            "  public_network_access_enabled = false\n"
            "  local_authentication_enabled  = false\n"
            "}"
        ),
    ),
)

INF_AZR_007 = RuleMetadata(
    rule_id="INF-AZR-007",
    title="Azure ML Compute Instance Exposes Public SSH or Public Node IP",
    severity=Severity.HIGH,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_machine_learning_compute_instance"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "An Azure Machine Learning compute instance enables public SSH access "
        "(`ssh.public_access_enabled = true`) or public node IP assignment "
        "(`node_public_ip_enabled = true`/omitted)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `node_public_ip_enabled = false` and `ssh { public_access_enabled = false }`.",
        ],
        patch_snippet=(
            'resource "azurerm_machine_learning_compute_instance" "secure" {\n'
            "  node_public_ip_enabled = false\n"
            "  ssh {\n"
            "    public_access_enabled = false\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AZR_008 = RuleMetadata(
    rule_id="INF-AZR-008",
    title="Azure OpenAI Deployment Missing Responsible AI (RAI) Content Filter Policy",
    severity=Severity.MEDIUM,
    provider=CloudProvider.AZURE,
    target_types=["azurerm_cognitive_deployment", "azurerm_cognitive_account"],
    compliance=ComplianceMapping(owasp_llm=["LLM01"], mitre_atlas=["AML.T0051"]),
    description=(
        "An Azure OpenAI model deployment omits `rai_policy_name` (Responsible AI content "
        "filter policy), or an account explicitly disables dynamic throttling guardrails."
    ),
    remediation=RemediationPatch(
        steps=[
            "Attach an explicit Responsible AI policy via `rai_policy_name` on every `azurerm_cognitive_deployment`.",
        ],
        patch_snippet=(
            'resource "azurerm_cognitive_deployment" "secure_gpt" {\n'
            '  rai_policy_name = "Microsoft.DefaultV2"\n'
            "}"
        ),
    ),
)


def _eval_azr_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _is_azure_ai_cognitive_kind(node):
        return []
    raw_pub = node.attributes.get("public_network_access_enabled")
    if is_unresolved(raw_pub):
        return []
    public_enabled = as_bool(raw_pub, default=True)
    if public_enabled is False:
        return []
    acls = unwrap_single_block(node.attributes.get("network_acls"))
    default_action = as_str(acls.get("default_action")) if acls else None
    if default_action and default_action.lower() == "deny":
        return []
    return [
        _make_finding(
            INF_AZR_001,
            node,
            "public_network_access_enabled is true/omitted without network_acls.default_action = \"Deny\"",
        )
    ]


def _eval_azr_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _is_azure_ai_cognitive_kind(node):
        return []
    raw_auth = node.attributes.get("local_auth_enabled")
    if is_unresolved(raw_auth):
        return []
    local_auth = as_bool(raw_auth, default=True)
    if local_auth is True:
        return [
            _make_finding(
                INF_AZR_002,
                node,
                "local_auth_enabled is true or omitted (static API keys permitted)",
            )
        ]
    return []


def _eval_azr_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if node.resource_type == "azurerm_cognitive_account":
        if not _is_azure_ai_cognitive_kind(node):
            return []
        cmk = unwrap_single_block(node.attributes.get("customer_managed_key"))
        if cmk is None or not as_str(cmk.get("key_vault_key_id")):
            return [
                _make_finding(
                    INF_AZR_003,
                    node,
                    "missing customer_managed_key block with key_vault_key_id",
                )
            ]
        return []

    enc = unwrap_single_block(node.attributes.get("encryption"))
    cmk = unwrap_single_block(node.attributes.get("customer_managed_key"))
    has_enc = enc is not None and bool(as_str(enc.get("key_id")) or as_str(enc.get("key_vault_id")))
    has_cmk = cmk is not None and bool(as_str(cmk.get("key_vault_key_id")))
    if not (has_enc or has_cmk):
        return [
            _make_finding(
                INF_AZR_003,
                node,
                "Azure ML workspace missing encryption/customer_managed_key configuration",
            )
        ]
    return []


def _eval_azr_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if as_bool(node.attributes.get("public_network_access_enabled"), default=True) is True:
        issues.append("public_network_access_enabled is true or omitted")
    if as_bool(node.attributes.get("high_business_impact"), default=False) is not True:
        issues.append("high_business_impact is false or omitted")
    if not as_str(node.attributes.get("image_build_compute_name")):
        issues.append("image_build_compute_name is missing")
    if issues:
        return [_make_finding(INF_AZR_004, node, "; ".join(issues))]
    return []


def _eval_azr_005(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _is_azure_ai_cognitive_kind(node):
        return []
    restricted = as_bool(node.attributes.get("outbound_network_access_restricted"), default=False)
    if restricted is not True:
        return [
            _make_finding(
                INF_AZR_005,
                node,
                "outbound_network_access_restricted is false or omitted",
            )
        ]
    return []


def _eval_azr_006(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if as_bool(node.attributes.get("public_network_access_enabled"), default=True) is True:
        issues.append("public_network_access_enabled is true or omitted")
    if as_bool(node.attributes.get("local_authentication_enabled"), default=True) is True:
        issues.append("local_authentication_enabled is true or omitted")
    return [_make_finding(INF_AZR_006, node, "; ".join(issues))] if issues else []


def _eval_azr_007(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if as_bool(node.attributes.get("node_public_ip_enabled"), default=True) is True:
        issues.append("node_public_ip_enabled is true or omitted")
    ssh_block = unwrap_single_block(node.attributes.get("ssh"))
    if ssh_block is not None and as_bool(ssh_block.get("public_access_enabled"), default=False) is True:
        issues.append("ssh.public_access_enabled is true")
    return [_make_finding(INF_AZR_007, node, "; ".join(issues))] if issues else []


def _eval_azr_008(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if node.resource_type == "azurerm_cognitive_deployment":
        if not as_str(node.attributes.get("rai_policy_name")):
            return [
                _make_finding(
                    INF_AZR_008,
                    node,
                    "azurerm_cognitive_deployment omits rai_policy_name",
                )
            ]
        return []
    # For cognitive accounts, only flag explicit disabling of dynamic throttling.
    if as_bool(node.attributes.get("dynamic_throttling_enabled"), default=True) is False:
        return [
            _make_finding(
                INF_AZR_008,
                node,
                "dynamic_throttling_enabled explicitly set to false",
            )
        ]
    return []


def register_azure_ai_rules(registry: RuleRegistry) -> None:
    """Register all Azure AI security rules (INF-AZR-001 .. INF-AZR-008)."""
    registry.register_rule(INF_AZR_001, _eval_azr_001)
    registry.register_rule(INF_AZR_002, _eval_azr_002)
    registry.register_rule(INF_AZR_003, _eval_azr_003)
    registry.register_rule(INF_AZR_004, _eval_azr_004)
    registry.register_rule(INF_AZR_005, _eval_azr_005)
    registry.register_rule(INF_AZR_006, _eval_azr_006)
    registry.register_rule(INF_AZR_007, _eval_azr_007)
    registry.register_rule(INF_AZR_008, _eval_azr_008)
