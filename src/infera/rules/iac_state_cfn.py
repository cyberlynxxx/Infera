"""Terraform state, remote backend, and CloudFormation parameter rules (INF-STF-001 .. INF-STF-003)."""

from __future__ import annotations

import re
from typing import Any

from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import as_bool, as_str
from infera.rules.registry import RuleRegistry

_STATE_SECRET_KEY_TOKENS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "HF_TOKEN",
    "HUGGINGFACE_TOKEN",
    "MASTER_KEY",
    "LITELLM_MASTER_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "PINECONE_API_KEY",
    "GEMINI_API_KEY",
    "AZURE_OPENAI_API_KEY",
)

_STATE_SECRET_VALUE_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b"
)

_CFN_SECRET_PARAM_RE = re.compile(r"(secret|api[_-]?key|token|password|credential)", re.IGNORECASE)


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


INF_STF_001 = RuleMetadata(
    rule_id="INF-STF-001",
    title="Plaintext AI or Cloud Credentials Stored in Terraform State",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["terraform_state"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Terraform state file (`*.tfstate` / `*.tfstate.backup`) contains plaintext AI "
        "provider or cloud credentials inside resource attributes or outputs. Anyone with "
        "state read access or repository access can extract live secrets."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate all exposed credentials immediately.",
            "Remove `.tfstate` files from version control and migrate to an encrypted remote backend.",
            "Use ephemeral secret references (Secrets Manager / Vault) instead of plaintext attributes.",
        ],
        patch_snippet=(
            "# Remove state from git and store remotely:\n"
            "git rm --cached terraform.tfstate\n"
            'echo "*.tfstate*" >> .gitignore'
        ),
    ),
)

INF_STF_002 = RuleMetadata(
    rule_id="INF-STF-002",
    title="Remote Terraform State Backend Missing Encryption or Locking",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["terraform_backend"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A remote Terraform state backend (`s3`, `gcs`, or `azurerm`) lacks encryption at "
        "rest (`encrypt = true` / `kms_key_id`) or state locking, risking exposure or "
        "corruption of infrastructure and AI credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enable `encrypt = true` and specify a customer-managed `kms_key_id` on S3 backends.",
            "Enable state locking via `dynamodb_table` or `use_lockfile = true`.",
        ],
        patch_snippet=(
            "terraform {\n"
            '  backend "s3" {\n'
            '    bucket       = "org-tf-state"\n'
            '    key          = "ai/terraform.tfstate"\n'
            "    encrypt      = true\n"
            '    kms_key_id   = "alias/terraform-state"\n'
            "    use_lockfile = true\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_STF_003 = RuleMetadata(
    rule_id="INF-STF-003",
    title="CloudFormation Secret Parameter Missing NoEcho: true",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["cfn_parameter"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A CloudFormation parameter whose name indicates a secret, API key, token, or "
        "password omits `NoEcho: true`, exposing sensitive AI credentials in console views, "
        "describe-stacks responses, and deployment logs."
    ),
    remediation=RemediationPatch(
        steps=[
            "Add `NoEcho: true` to the parameter definition, or better, switch to dynamic references (`{{resolve:secretsmanager:...}}`).",
        ],
        patch_snippet=(
            "Parameters:\n"
            "  OpenAIApiKey:\n"
            "    Type: String\n"
            "    NoEcho: true"
        ),
    ),
)


def _scan_state_obj(obj: Any, path: str, hits: list[str]) -> None:
    if len(hits) >= 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            new_path = f"{path}.{key_str}" if path else key_str
            if any(tok in key_str.upper() for tok in _STATE_SECRET_KEY_TOKENS) and isinstance(v, str) and len(v.strip()) >= 8:
                hits.append(f"sensitive key '{new_path}' present in state [REDACTED]")
                continue
            _scan_state_obj(v, new_path, hits)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_state_obj(item, f"{path}[{idx}]", hits)
    elif isinstance(obj, str) and _STATE_SECRET_VALUE_RE.search(obj):
        hits.append(f"credential pattern detected at '{path}' [REDACTED]")


def _eval_stf_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hits: list[str] = []
    _scan_state_obj(node.attributes.get("outputs", {}), "outputs", hits)
    _scan_state_obj(node.attributes.get("resources", []), "resources", hits)
    if hits:
        return [_make_finding(INF_STF_001, node, "; ".join(dict.fromkeys(hits)))]
    return []


def _eval_stf_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    btype = (as_str(node.attributes.get("backend_type")) or node.name).lower()
    issues: list[str] = []
    if btype == "s3":
        if as_bool(node.attributes.get("encrypt"), default=False) is not True:
            issues.append("S3 backend missing encrypt = true")
        if not as_str(node.attributes.get("kms_key_id")):
            issues.append("S3 backend missing kms_key_id")
        if not as_str(node.attributes.get("dynamodb_table")) and as_bool(
            node.attributes.get("use_lockfile"), default=False
        ) is not True:
            issues.append("S3 backend missing state locking (dynamodb_table or use_lockfile)")
    elif btype == "gcs":
        if not as_str(node.attributes.get("encryption_key")):
            issues.append("GCS backend missing encryption_key (CMEK)")
    elif btype == "azurerm":
        if as_bool(node.attributes.get("use_oidc"), default=False) is not True and as_str(
            node.attributes.get("access_key")
        ):
            issues.append("AzureRM backend uses static access_key instead of OIDC/Managed Identity")
        if not as_str(node.attributes.get("storage_account_name")):
            issues.append("AzureRM backend missing storage_account_name")
    else:
        return []

    if issues:
        return [_make_finding(INF_STF_002, node, "; ".join(issues))]
    return []


def _eval_stf_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _CFN_SECRET_PARAM_RE.search(node.name):
        return []
    no_echo = as_bool(node.attributes.get("no_echo"), default=False)
    if no_echo is not True:
        return [
            _make_finding(
                INF_STF_003,
                node,
                f"CloudFormation secret parameter '{node.name}' omits NoEcho: true",
            )
        ]
    return []


def register_iac_state_cfn_rules(registry: RuleRegistry) -> None:
    """Register state, backend, and CloudFormation rules (INF-STF-001 .. INF-STF-003)."""
    registry.register_rule(INF_STF_001, _eval_stf_001)
    registry.register_rule(INF_STF_002, _eval_stf_002)
    registry.register_rule(INF_STF_003, _eval_stf_003)
