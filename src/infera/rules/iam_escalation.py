"""IAM & Kubernetes RBAC privilege escalation rules (INF-IAM-001 .. INF-IAM-005)."""

from __future__ import annotations

from infera.graph.analyzer import is_ai_iam_role
from infera.graph.iam_eval import (
    detect_aws_broad_assume_role,
    detect_aws_passrole_escalation,
    detect_aws_self_escalation,
    detect_gcp_iam_escalation,
    detect_k8s_rbac_escalation,
    evaluate_aws_role_permissions,
)
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import EdgeType, InfrastructureGraph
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


INF_IAM_001 = RuleMetadata(
    rule_id="INF-IAM-001",
    title="AWS `iam:PassRole` Escalation Path on AI/ML Role",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_iam_role"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "An IAM role combines unconstrained `iam:PassRole` with compute or AI creation "
        "permissions (`sagemaker:CreateNotebookInstance`, `sagemaker:CreateTrainingJob`, "
        "`bedrock:CreateAgent`, `lambda:CreateFunction` + `lambda:InvokeFunction`, or "
        "`ec2:RunInstances`), allowing privilege escalation to any assumable role."
    ),
    remediation=RemediationPatch(
        steps=[
            "Scope `iam:PassRole` to specific role ARNs rather than `*`.",
            "Add an `iam:PassedToService` condition and attach an IAM permissions boundary.",
        ],
        patch_snippet=(
            '{\n'
            '  "Effect": "Allow",\n'
            '  "Action": "iam:PassRole",\n'
            '  "Resource": "arn:aws:iam::123456789012:role/scoped-ml-exec",\n'
            '  "Condition": { "StringEquals": { "iam:PassedToService": "sagemaker.amazonaws.com" } }\n'
            "}"
        ),
    ),
)

INF_IAM_002 = RuleMetadata(
    rule_id="INF-IAM-002",
    title="AWS IAM Self-Escalation Permissions Granted to Role",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_iam_role"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "An IAM role effectively permits self-escalation actions (`iam:PutRolePolicy`, "
        "`iam:AttachRolePolicy`, `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, "
        "`iam:UpdateAssumeRolePolicy`, or `iam:CreateAccessKey`) without an explicit Deny or boundary."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove IAM policy/key mutation permissions from AI/ML runtime roles.",
            "Enforce a permissions boundary capping maximum effective actions.",
        ],
        patch_snippet='permissions_boundary = aws_iam_policy.ml_boundary.arn',
    ),
)

INF_IAM_003 = RuleMetadata(
    rule_id="INF-IAM-003",
    title="Overly Broad `sts:AssumeRole` or Unconstrained Cross-Account Trust",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_iam_role"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "An IAM role allows `sts:AssumeRole` on `Resource: '*'` or trusts an external AWS "
        "account without `sts:ExternalId` or `aws:PrincipalOrgID`, enabling multi-hop role chaining."
    ),
    remediation=RemediationPatch(
        steps=[
            "Restrict `sts:AssumeRole` to explicit target role ARNs.",
            "Require `sts:ExternalId` or `aws:PrincipalOrgID` on cross-account trust policies.",
        ],
        patch_snippet=(
            '"Condition": {\n'
            '  "StringEquals": { "sts:ExternalId": "${var.external_id}" }\n'
            "}"
        ),
    ),
)

INF_IAM_004 = RuleMetadata(
    rule_id="INF-IAM-004",
    title="GCP AI Service Account Granted Primitive or Escalation Role",
    severity=Severity.CRITICAL,
    provider=CloudProvider.GCP,
    target_types=[
        "google_project_iam_member",
        "google_project_iam_binding",
        "google_service_account_iam_member",
        "google_service_account_iam_binding",
        "google_folder_iam_member",
        "google_folder_iam_binding",
        "google_organization_iam_member",
        "google_organization_iam_binding",
        "google_project_iam_custom_role",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "A GCP IAM binding or custom role assigns primitive/escalation roles (`roles/owner`, "
        "`roles/editor`, `roles/iam.serviceAccountTokenCreator`, `roles/iam.serviceAccountKeyAdmin`, "
        "`roles/iam.serviceAccountUser`, or `iam.serviceAccounts.actAs`) to an AI workload or SA."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace primitive or token-creator roles with least-privilege predefined Vertex/Storage roles.",
            "Bind `iam.serviceAccountUser` strictly on the individual target service account.",
        ],
        patch_snippet='role = "roles/aiplatform.user"',
    ),
)

INF_IAM_005 = RuleMetadata(
    rule_id="INF-IAM-005",
    title="Kubernetes RBAC Grants Escalation Privileges to AI ServiceAccount",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["k8s_role", "k8s_clusterrole"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "A Kubernetes Role or ClusterRole grants privilege escalation verbs (`impersonate`, "
        "`bind`, `escalate`, `*`), `pods/exec`, wildcard resources, or `secrets` read combined "
        "with `pods` create."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove escalation verbs (`impersonate`, `bind`, `escalate`, `*`) and `pods/exec`.",
            "Restrict RBAC permissions strictly to the namespace and resources required by the workload.",
        ],
        patch_snippet=(
            "rules:\n"
            "  - apiGroups: [\"\"]\n"
            "    resources: [\"configmaps\"]\n"
            "    verbs: [\"get\"]"
        ),
    ),
)


def _eval_iam_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    perms = evaluate_aws_role_permissions(node, graph)
    hits = detect_aws_passrole_escalation(perms)
    if not hits:
        return []
    return [_make_finding(INF_IAM_001, node, "; ".join(hits))]


def _eval_iam_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not is_ai_iam_role(node, graph):
        return []
    perms = evaluate_aws_role_permissions(node, graph)
    hits = detect_aws_self_escalation(perms)
    if not hits:
        return []
    return [_make_finding(INF_IAM_002, node, f"self-escalation actions: {hits}")]


def _eval_iam_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    perms = evaluate_aws_role_permissions(node, graph)
    hits = detect_aws_broad_assume_role(node, perms, graph)
    if not hits:
        return []
    return [_make_finding(INF_IAM_003, node, "; ".join(hits))]


def _eval_iam_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hits = detect_gcp_iam_escalation(node)
    if not hits:
        return []
    # Scope to AI-linked service accounts or AI/ML/vertex named bindings.
    is_linked_ai = bool(graph.incoming(node.id, {EdgeType.ESCALATES_TO}))
    raw_text = f"{node.name} {node.attributes}".lower()
    if is_linked_ai or any(tok in raw_text for tok in ("vertex", "notebook", "workbench", "ml-", "-ml", "ai-", "rag", "llm")):
        return [_make_finding(INF_IAM_004, node, "; ".join(hits))]
    return []


def _eval_iam_005(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hits = detect_k8s_rbac_escalation(node)
    if not hits:
        return []
    # Check if bound to any ServiceAccount or named for AI/LLM workloads.
    raw_name = node.name.lower()
    bound_names: list[str] = []
    for edge in graph.incoming(node.id, {EdgeType.REFERENCES}):
        binding = graph.nodes.get(edge.source_id)
        if binding is None:
            continue
        for sa_edge in graph.incoming(binding.id, {EdgeType.USES_SERVICE_ACCOUNT}):
            sa = graph.nodes.get(sa_edge.source_id)
            if sa is not None:
                bound_names.append(sa.name.lower())
    evidence = "; ".join(hits)
    if bound_names:
        evidence = f"bound to {sorted(set(bound_names))}: {evidence}"
    if bound_names or any(tok in raw_name for tok in ("llm", "ai", "ml", "vllm", "ollama", "rag", "agent", "ray")):
        return [_make_finding(INF_IAM_005, node, evidence)]
    return []


def register_iam_escalation_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_IAM_001, _eval_iam_001)
    registry.register_rule(INF_IAM_002, _eval_iam_002)
    registry.register_rule(INF_IAM_003, _eval_iam_003)
    registry.register_rule(INF_IAM_004, _eval_iam_004)
    registry.register_rule(INF_IAM_005, _eval_iam_005)
