"""High-entropy secrets, GitLab/Bitbucket CI, and Pulumi AI rules (INF-SEC-001 .. INF-SEC-003)."""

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


INF_SEC_001 = RuleMetadata(
    rule_id="INF-SEC-001",
    title="High-Entropy or Provider-Prefixed AI/Cloud Credential Leaked",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["secret_leak"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A high-entropy credential or provider-prefixed secret (`sk-`, `sk-proj-`, `sk-ant-`, "
        "`pcsk_`, `hf_`, `AIza`, `AKIA`, `ghp_`, `glpat-`, `xoxb-`, or private PEM key) was "
        "detected in source, configuration, `.env`, or git history."
    ),
    remediation=RemediationPatch(
        steps=[
            "Revoke and rotate the leaked credential immediately.",
            "Move secrets to a managed secret manager and purge leaked commits from git history if applicable.",
        ],
        patch_snippet='API_KEY=${SECRET_MANAGER_REF}',
    ),
)

INF_SEC_002 = RuleMetadata(
    rule_id="INF-SEC-002",
    title="GitLab CI or Bitbucket Pipeline Exposes Secrets or Broad OIDC",
    severity=Severity.CRITICAL,
    provider=CloudProvider.CICD,
    target_types=["gitlab_ci_pipeline", "bitbucket_pipeline"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A GitLab CI or Bitbucket Pipelines configuration defines unmasked/plaintext AI or cloud "
        "secret variables, prints secrets in scripts (`echo $KEY` / `printenv`), omits immutable "
        "SHA pinning on remote includes, or configures overly broad OIDC `id_tokens`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Mark CI secret variables as masked and protected, and remove plaintext values from YAML.",
            "Pin remote/project includes to immutable 40-char commit SHAs and scope OIDC audiences.",
        ],
        patch_snippet='id_tokens:\n  AWS_OIDC:\n    aud: https://sts.amazonaws.com',
    ),
)

INF_SEC_003 = RuleMetadata(
    rule_id="INF-SEC-003",
    title="Pulumi AI/Cloud Resource Configured Insecurely",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["pulumi_resource"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A Pulumi Python or TypeScript resource provisions an insecure Cloud AI asset such as a "
        "public SageMaker notebook, unencrypted model S3 bucket, public-read bucket ACL, missing "
        "Bedrock guardrail, or wildcard IAM role policy."
    ),
    remediation=RemediationPatch(
        steps=[
            "Disable direct internet/public access, attach KMS keys and guardrails, and scope IAM actions/resources tightly.",
        ],
        patch_snippet='direct_internet_access="Disabled",\nkms_key_id=kms_key.arn',
    ),
)


def _eval_sec_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    kind = str(node.attributes.get("kind", "secret"))
    preview = str(node.attributes.get("preview", ""))
    src_kind = str(node.attributes.get("source_kind", "working_tree"))
    ent = node.attributes.get("entropy", 0.0)
    origin = f" [git history commit {node.attributes.get('commit')}]" if src_kind == "git_history" else ""
    return [_make_finding(INF_SEC_001, node, f"{kind} ({preview}, entropy={ent}){origin}")]


def _eval_sec_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    issues = node.attributes.get("issues", [])
    if not issues:
        return []
    return [_make_finding(INF_SEC_002, node, "; ".join(str(i) for i in issues))]


def _eval_sec_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    issues = node.attributes.get("issues", [])
    if not issues:
        return []
    ctype = str(node.attributes.get("canonical_type", node.attributes.get("pulumi_type", "")))
    return [_make_finding(INF_SEC_003, node, f"Pulumi {ctype}: {'; '.join(str(i) for i in issues)}")]


def register_secrets_ci_multi_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_SEC_001, _eval_sec_001)
    registry.register_rule(INF_SEC_002, _eval_sec_002)
    registry.register_rule(INF_SEC_003, _eval_sec_003)
