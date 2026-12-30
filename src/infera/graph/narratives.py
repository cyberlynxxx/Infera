"""Deterministic Red Team Kill-Chain Narratives mapped to MITRE ATLAS phases."""

from __future__ import annotations

from typing import TYPE_CHECKING

from infera.models.finding import Finding
from infera.models.graph import KillChainNarrative, KillChainPhase

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult

_BLUE_TEAM_CHECKS: dict[str, list[str]] = {
    "INF-CHN-001": [
        "Verify SageMaker direct internet access: `aws sagemaker describe-notebook-instance --notebook-instance-name <name> --query DirectInternetAccess`",
        "Check Vertex Workbench public IP: `gcloud workbench instances describe <name> --location <zone> --format='value(gceSetup.disablePublicIp)'`",
        "Review attached role S3 permissions with IAM Access Analyzer.",
    ],
    "INF-CHN-002": [
        "Inspect Bedrock Agent guardrail attachment: `aws bedrock-agent get-agent --agent-id <id> --query agent.guardrailConfiguration`",
        "Confirm agent execution role cannot invoke arbitrary Lambda functions or write unrestricted S3 prefixes.",
    ],
    "INF-CHN-003": [
        "Probe internal Vector DB endpoint reachability from outside the VPC/cluster namespace.",
        "Confirm API key auth and TLS enforcement are active in runtime environment variables.",
    ],
    "INF-CHN-004": [
        "Rotate any literal provider keys found in workload manifests and inspect billing logs for anomalous usage.",
        "Confirm inference service type is `ClusterIP` or behind an authenticated TLS gateway.",
    ],
    "INF-CHN-005": [
        "Inspect GitHub Actions workflow branch protection and OIDC `sub` claim restrictions in AWS IAM / GCP Workload Identity.",
        "Verify `aws iam get-role --role-name <role> --query Role.AssumeRolePolicyDocument` enforces exact repo and ref.",
    ],
    "INF-CHN-006": [
        "Check running pod securityContext: `kubectl get pod <pod> -o jsonpath='{.spec.securityContext}'`",
        "Audit container startup flags for `--trust-remote-code` and unpinned `:latest` tags.",
    ],
    "INF-CHN-007": [
        "Verify AI gateway requires authentication (`WEBUI_AUTH=true` / LiteLLM `master_key`).",
        "Confirm MCP server binds to loopback or requires TLS + bearer token and restricts filesystem/shell tools.",
    ],
    "INF-CHN-008": [
        "Verify remote Terraform state backend encryption: `aws s3api get-bucket-encryption --bucket <state-bucket>`",
        "Rotate credentials previously written into `.tfstate` and inspect state access logs.",
    ],
    "INF-CHN-009": [
        "Inspect deployed CloudFormation template parameters and IAM role inline policies via `aws cloudformation get-template`.",
        "Verify target S3 bucket public access block has all four flags enabled.",
    ],
    "INF-CHN-010": [
        "Inspect rendered Helm release values: `helm get values <release> -n <namespace>`",
        "Confirm LLM runtime and Vector DB enforce auth and TLS inside the cluster.",
    ],
    "INF-CHN-011": [
        "Audit deployed container user: `kubectl exec <pod> -- id` (verify non-zero UID).",
        "Confirm agent tool registry excludes raw `ShellTool` / `PythonREPLTool` and limits IAM scope.",
    ],
    "INF-CHN-012": [
        "Simulate effective IAM policy with `aws iam simulate-principal-policy` or review `kubectl auth can-i --as=system:serviceaccount:<ns>:<sa> --list`.",
        "Check for missing permissions boundaries on AI runtime roles.",
    ],
    "INF-CHN-013": [
        "Verify container image digests are pinned in deployment manifests (`image@sha256:...`).",
        "Confirm model loaders use `safetensors` or `torch.load(..., weights_only=True)` and `trust_remote_code=False`.",
    ],
    "INF-CHN-014": [
        "Check whether hardcoded keys in application repositories match active tokens in cloud/vector infrastructure.",
        "Verify cross-repo service traffic uses TLS and short-lived workload identity.",
    ],
    "INF-CHN-015": [
        "Verify gateway RPM/TPM/budget caps and Ingress rate-limit annotations.",
        "Check HPA upper bounds: `kubectl get hpa -n <namespace>` and GPU billing alerts.",
    ],
    "INF-CHN-016": [
        "Confirm EC2 metadata service requires IMDSv2: `aws ec2 describe-instances --query 'Reservations[].Instances[].MetadataOptions.HttpTokens'`.",
        "Verify outbound URL allowlist blocks `169.254.169.254` and RFC1918 CIDRs.",
    ],
    "INF-CHN-017": [
        "Inspect compiled client bundles for `NEXT_PUBLIC_`/`VITE_` AI secrets and disable `dangerouslyAllowBrowser`.",
        "Verify remote TS/JS MCP endpoints enforce auth middleware and do not invoke `child_process.exec`.",
    ],
    "INF-CHN-018": [
        "Check namespace NetworkPolicies: `kubectl get networkpolicy -n <namespace>`.",
        "Verify exposed pods cannot reach internal Vector DB/Ray/Ollama ports directly.",
    ],
    "INF-CHN-019": [
        "Audit tokenizer `chat_template` values and convert legacy `.pt`/`.pkl` weights to `.safetensors`.",
        "Verify outbound egress restrictions prevent arbitrary callback connections from inference pods.",
    ],
    "INF-CHN-020": [
        "Inspect cloud SG/Firewall/NSG rules for `0.0.0.0/0` on AI/DB ports.",
        "Verify managed RAG/Vector databases disable public accessibility and use private endpoints.",
    ],
    "INF-CHN-021": [
        "Audit system prompt templates for unframed external RAG/user variables.",
        "Confirm destructive agent tools require explicit human approval before execution.",
    ],
    "INF-CHN-022": [
        "Rotate any leaked AI/cloud credentials in git history or CI configs immediately.",
        "Verify GitLab CI / Bitbucket Pipelines variables are masked and protected.",
    ],
    "INF-CHN-023": [
        "Confirm MLflow, MinIO, ClearML, and W&B endpoints require auth and TLS on private networks.",
    ],
    "INF-CHN-024": [
        "Audit Pulumi AI stacks for public notebook access, wildcard IAM policies, and unencrypted model buckets.",
    ],
    "INF-CHN-025": [
        "Verify PII redaction runs prior to vector ingestion/fine-tuning and output guardrails are attached.",
    ],
    "INF-CHN-026": [
        "Trace API/MCP handler arguments into imported helper functions and enforce allowlists at the sink.",
        "Verify cloud instances require IMDSv2 (`http_tokens = required`).",
    ],
    "INF-CHN-027": [
        "Diff rendered `kustomize build` output against base manifests for privileged/root/hostNetwork regressions.",
    ],
    "INF-CHN-028": [
        "Audit `kustomization.yaml` `secretGenerator` entries and rotate any committed plaintext credentials.",
    ],
    "INF-CHN-029": [
        "Rotate shared hardcoded AI/vector keys and move configuration modules to runtime secret injection.",
    ],
    "INF-CHN-030": [
        "Confirm Kustomize `images` transformers pin AI/ML workloads to immutable release tags or `sha256` digests.",
    ],
}

_PHASE_TEMPLATES = (
    ("Initial Access", "AML.T0040"),
    ("Execution / Pivot", "AML.T0012"),
    ("Privilege Escalation", "AML.T0044"),
    ("Impact / Exfiltration", "AML.T0025"),
)


def _build_narrative_for_chain(chain: Finding) -> KillChainNarrative:
    loc_str = f"{chain.location.file_path}:{chain.location.start_line}"
    nodes = chain.chain_nodes or [chain.resource_address]
    edges = chain.chain_edges or [chain.evidence]

    phases: list[KillChainPhase] = []
    total_steps = max(1, min(len(nodes), 4))
    for idx in range(total_steps):
        if idx == total_steps - 1 and total_steps >= 2:
            phase_name, tech = _PHASE_TEMPLATES[3]
        else:
            phase_name, tech = _PHASE_TEMPLATES[min(idx, len(_PHASE_TEMPLATES) - 1)]
        if chain.compliance.mitre_atlas and idx == 0:
            tech = chain.compliance.mitre_atlas[0]
        edge_detail = edges[idx] if idx < len(edges) else chain.evidence
        phases.append(
            KillChainPhase(
                phase=phase_name,
                technique=tech,
                resource=nodes[idx],
                location=loc_str,
                detail=edge_detail,
            )
        )

    if len(phases) == 1:
        phases.append(
            KillChainPhase(
                phase="Impact / Exfiltration",
                technique=chain.compliance.mitre_atlas[0] if chain.compliance.mitre_atlas else "AML.T0025",
                resource=chain.resource_address,
                location=loc_str,
                detail=chain.description,
            )
        )

    checks = list(
        _BLUE_TEAM_CHECKS.get(
            chain.rule_id,
            [
                f"Inspect resource configuration at {loc_str}.",
                "Validate effective permissions and network exposure in the target environment.",
            ],
        )
    )
    return KillChainNarrative(
        chain_rule_id=chain.rule_id,
        title=chain.title,
        severity=chain.severity,
        resource_address=chain.resource_address,
        phases=phases,
        blue_team_checks=checks,
    )


def generate_kill_chain_narratives(result: ScanResult) -> list[KillChainNarrative]:
    """Generate deterministic phased MITRE ATLAS narratives for all active attack chains."""
    return [
        _build_narrative_for_chain(chain)
        for chain in result.attack_chain_findings
    ]
