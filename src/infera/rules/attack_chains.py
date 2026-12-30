"""Cross-resource multi-hop AI attack chain rules (INF-CHN-001 .. INF-CHN-030)."""

from __future__ import annotations

from infera.graph.analyzer import (
    find_hardcoded_secrets,
    is_gcp_notebook_public,
    is_llm_runtime,
    is_publicly_exposed_workload,
    is_sagemaker_notebook_public,
    is_vector_db,
    is_vector_db_unauthenticated,
    is_vector_db_without_tls,
    role_has_broad_storage_access,
    role_has_broad_tool_execution,
)
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import EdgeType, InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode, ResourceSource
from infera.parsers.hcl_normalizer import as_str, parse_embedded_policy_doc, unwrap_single_block
from infera.rules.agentic_ai import (
    _eval_agt_001,
    _eval_agt_002,
    _eval_agt_003,
    _eval_agt_004,
)
from infera.rules.cicd_ai import (
    has_broad_github_oidc_trust,
    is_untrusted_pr_target_oidc_workflow,
)
from infera.rules.data_governance_ai import (
    _eval_dat_001,
    _eval_dat_002,
    _eval_dat_003,
)
from infera.rules.dockerfile_ai import _eval_dck_001, _eval_dck_002
from infera.rules.finops_gpu import _eval_fin_001, _eval_fin_002
from infera.rules.iac_state_cfn import _eval_stf_001, _eval_stf_002
from infera.rules.kustomize_crossfile import (
    _eval_kst_001,
    _eval_kst_002,
    _eval_kst_003,
    _eval_xfl_001,
    _eval_xfl_002,
)
from infera.rules.mlops import (
    has_unpinned_model_or_image,
    has_unsafe_deserialization,
)
from infera.rules.network_ai import (
    _eval_net_001,
    _eval_net_002,
    _eval_net_003,
    _eval_net_004,
    _eval_net_005,
)
from infera.rules.prompt_agent_audit import _eval_prm_001, _eval_prm_003
from infera.rules.python_ai import _eval_app_001, _eval_app_002, _eval_app_003, _eval_app_004
from infera.rules.registry import RuleRegistry
from infera.rules.secrets_ci_multi import _eval_sec_001, _eval_sec_002, _eval_sec_003
from infera.rules.supply_chain_taint import _eval_sup_001, _eval_sup_003, _eval_sup_005
from infera.rules.ts_js_ai import _eval_ts_001, _eval_ts_002, _eval_ts_004

INF_CHN_001 = RuleMetadata(
    rule_id="INF-CHN-001",
    title="Attack Chain: Public Notebook -> Over-Privileged Role -> Sensitive RAG/Training Bucket",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "aws_sagemaker_notebook_instance",
        "google_workbench_instance",
        "google_notebooks_instance",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A publicly reachable SageMaker or Vertex AI notebook assumes an over-privileged "
        "IAM role or service account with broad access to S3/GCS storage containing "
        "training datasets, model weights, or RAG documents."
    ),
    remediation=RemediationPatch(
        steps=[
            "Disable direct internet / public IP access on the notebook instance.",
            "Scope the execution role / service account to least-privilege prefixes and read-only actions where possible.",
            "Enforce KMS/CMEK encryption and VPC endpoint policies on the target storage bucket.",
        ],
        patch_snippet=(
            'direct_internet_access = "Disabled"\n'
            "subnet_id              = aws_subnet.private_ml.id\n"
            "# Scope IAM policy to specific bucket prefix & actions"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_002 = RuleMetadata(
    rule_id="INF-CHN-002",
    title="Attack Chain: Unprotected Bedrock Agent -> Broad Tool Execution Role",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_bedrockagent_agent"],
    compliance=ComplianceMapping(owasp_llm=["LLM01"], mitre_atlas=["AML.T0051"]),
    description=(
        "A Bedrock Agent configured without guardrails assumes an IAM role granting "
        "broad tool mutation permissions (`lambda:InvokeFunction`, `s3:PutObject`, `s3:*`, "
        "or `*`), allowing prompt injection to escalate into unauthorized cloud actions."
    ),
    remediation=RemediationPatch(
        steps=[
            "Attach a Bedrock Guardrail with prompt-attack filtering to the agent.",
            "Restrict the agent execution role to exact Lambda function ARNs and minimal S3 permissions.",
        ],
        patch_snippet=(
            "guardrail_configuration {\n"
            "  guardrail_identifier = aws_bedrock_guardrail.main.guardrail_id\n"
            "  guardrail_version    = aws_bedrock_guardrail_version.v1.version\n"
            "}"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_003 = RuleMetadata(
    rule_id="INF-CHN-003",
    title="Attack Chain: Public Unauthenticated Vector DB -> RAG Poisoning",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "aws_bedrockagent_knowledge_base",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "A publicly exposed vector database without authentication and without TLS is "
        "connected to an LLM/RAG service, enabling external attackers to inject malicious "
        "embeddings or documents directly into retrieval-augmented context."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove public exposure from the vector database (bind to `127.0.0.1` / `ClusterIP` / VPC endpoint).",
            "Enable authentication and TLS encryption in transit for all vector DB connections.",
        ],
        patch_snippet=(
            "environment:\n"
            "  QDRANT__SERVICE__API_KEY: ${QDRANT_API_KEY}\n"
            '  QDRANT__SERVICE__ENABLE_TLS: "true"'
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_004 = RuleMetadata(
    rule_id="INF-CHN-004",
    title="Attack Chain: Public LLM Inference Service + Hardcoded API Keys",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A single LLM inference or proxy workload (e.g. LiteLLM, vLLM, Ollama) is both "
        "publicly exposed without authentication AND embeds hardcoded AI provider API "
        "keys in its environment, enabling immediate credential abuse and model jacking."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate all hardcoded provider API keys immediately.",
            "Move credentials to Kubernetes Secrets / external secret stores.",
            "Restrict network exposure behind an authenticated TLS gateway.",
        ],
        patch_snippet=(
            "env:\n"
            "  - name: OPENAI_API_KEY\n"
            "    valueFrom:\n"
            "      secretKeyRef:\n"
            "        name: llm-api-keys\n"
            "        key: openai-api-key"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_005 = RuleMetadata(
    rule_id="INF-CHN-005",
    title="Attack Chain: Untrusted GitHub Actions PR Workflow -> Broad OIDC Role -> Cloud AI Access",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["github_actions_workflow"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "A `pull_request_target` GitHub Actions workflow assumes a linked Terraform IAM role "
        "whose GitHub OIDC trust policy allows overly broad `sub` claims and grants broad "
        "AI/S3/Bedrock permissions, enabling fork pull requests to compromise cloud AI assets."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace `pull_request_target` with `pull_request` and remove OIDC permissions on untrusted PR runs.",
            "Pin `token.actions.githubusercontent.com:sub` to an exact repository and protected branch/environment.",
            "Scope IAM permissions attached to the CI/CD role to least privilege.",
        ],
        patch_snippet=(
            'on:\n'
            '  push:\n'
            '    branches: [main]\n'
            '# In Terraform IAM trust policy:\n'
            '"token.actions.githubusercontent.com:sub" = "repo:org/repo:ref:refs/heads/main"'
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_006 = RuleMetadata(
    rule_id="INF-CHN-006",
    title="Attack Chain: Public MLOps/LLM -> Unsafe Deserialization -> Privileged Container",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0012"]),
    description=(
        "A publicly exposed LLM inference or MLOps service runs with unsafe model "
        "deserialization (`trust_remote_code` / `ALLOW_PICKLE`) or unpinned models inside "
        "a privileged, root, or sensitive-hostPath container, enabling unauthenticated RCE "
        "to host breakout."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove public exposure and bind the service behind an authenticated gateway.",
            "Disable `trust_remote_code`/`ALLOW_PICKLE` and pin immutable model SHA revisions.",
            "Drop container privileges, run as non-root, and remove sensitive `hostPath` mounts.",
        ],
        patch_snippet=(
            "securityContext:\n"
            "  runAsNonRoot: true\n"
            "  runAsUser: 1000\n"
            "  privileged: false"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_007 = RuleMetadata(
    rule_id="INF-CHN-007",
    title="Attack Chain: Public AI Gateway/UI -> Risky MCP Server -> Local/Cloud Pivot",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AGENTIC,
    target_types=["agentic_gateway", "docker_compose_service", "k8s_deployment", "k8s_pod"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0048"]),
    description=(
        "A publicly exposed AI Gateway or Agent UI connects to an MCP server that lacks "
        "authentication/TLS, exposes unrestricted shell/root tools, or embeds plaintext credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enable authentication (`WEBUI_AUTH=true` / `master_key`) and restrict Gateway exposure.",
            "Remove unrestricted shell/root MCP tools and inject credentials via env references.",
        ],
        patch_snippet=(
            "# Enforce auth on gateway and restrict MCP server scope:\n"
            "WEBUI_AUTH: \"true\"\n"
            "# Remove --allow-all / shell tools from mcp.json"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_008 = RuleMetadata(
    rule_id="INF-CHN-008",
    title="Attack Chain: Plaintext .tfstate Secrets + Unencrypted Backend -> Cloud AI Takeover",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["terraform_state"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Terraform state file contains plaintext AI/Cloud secrets alongside an unencrypted "
        "remote state backend or linked cloud AI/IAM resources, exposing live credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate all leaked credentials and remove `.tfstate` from git history.",
            "Enable `encrypt = true`, `kms_key_id`, and locking on the remote state backend.",
        ],
        patch_snippet=(
            'backend "s3" {\n'
            "  encrypt      = true\n"
            '  kms_key_id   = "alias/terraform-state"\n'
            "  use_lockfile = true\n"
            "}"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_009 = RuleMetadata(
    rule_id="INF-CHN-009",
    title="Attack Chain: CloudFormation Public AI Stack -> Over-Privileged IAM Role -> S3 Bucket",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_notebook_instance", "aws_bedrockagent_agent"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A CloudFormation-managed SageMaker notebook or Bedrock Agent exposed publicly assumes "
        "an `AWS::IAM::Role` with wildcard policies granting broad access to an `AWS::S3::Bucket`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `DirectInternetAccess: Disabled` in the CloudFormation template.",
            "Replace wildcard `Action`/`Resource` statements with least-privilege bucket prefixes.",
        ],
        patch_snippet=(
            "Properties:\n"
            "  DirectInternetAccess: Disabled\n"
            "  RootAccess: Disabled"
        ),
    ),
    is_chain_rule=True,
)

INF_CHN_010 = RuleMetadata(
    rule_id="INF-CHN-010",
    title="Attack Chain: Helm Public LLM Runtime -> Unauthenticated Vector DB",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["k8s_deployment", "k8s_statefulset", "k8s_pod"],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "A Helm-rendered LLM inference deployment exposed publicly connects to an "
        "unauthenticated/unencrypted Vector DB within the same chart release."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `serviceType: ClusterIP` in Helm `values.yaml`.",
            "Enable API key authentication and TLS on the chart's Vector DB.",
        ],
        patch_snippet=(
            "# values.yaml\n"
            "serviceType: ClusterIP\n"
            "qdrant:\n"
            "  enableTls: true\n"
            "  apiKeySecret: qdrant-api-key"
        ),
    ),
    is_chain_rule=True,
)


def _eval_chn_001(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    # AWS SageMaker Notebook -> IAM Role -> Policy -> S3 Bucket
    for nb in graph.get_by_type("aws_sagemaker_notebook_instance"):
        if not is_sagemaker_notebook_public(nb):
            continue
        for role_edge in graph.outgoing(nb.id, {EdgeType.ASSUMES_ROLE}):
            role = graph.nodes.get(role_edge.target_id)
            if role is None:
                continue
            has_broad, policies, ev = role_has_broad_storage_access(role, graph)
            if not has_broad:
                continue
            bucket_node: ResourceNode | None = None
            for pol in policies:
                for st_edge in graph.outgoing(pol.id, {EdgeType.ACCESSES_STORAGE}):
                    cand = graph.nodes.get(st_edge.target_id)
                    if cand is not None and cand.resource_type == "aws_s3_bucket":
                        bucket_node = cand
                        break
                if bucket_node is not None:
                    break
            if bucket_node is None:
                continue
            chain_nodes = [nb.address, role.address, bucket_node.address]
            chain_edges = [
                f"{nb.address} --assumes_role--> {role.address}",
                f"{role.address} --broad_s3_policy--> {bucket_node.address}",
            ]
            findings.append(
                Finding(
                    rule_id=INF_CHN_001.rule_id,
                    title=INF_CHN_001.title,
                    severity=INF_CHN_001.severity,
                    provider=CloudProvider.AWS,
                    resource_id=nb.id,
                    resource_address=nb.address,
                    resource_type=nb.resource_type,
                    location=nb.location,
                    compliance=INF_CHN_001.compliance,
                    description=INF_CHN_001.description,
                    evidence=f"Public notebook -> {role.address} ({ev}) -> {bucket_node.address}",
                    remediation=INF_CHN_001.remediation,
                    chain_nodes=chain_nodes,
                    chain_edges=chain_edges,
                )
            )

    # GCP Workbench / Notebook -> Service Account -> GCS Bucket
    for nb in graph.get_by_type("google_workbench_instance", "google_notebooks_instance"):
        if not is_gcp_notebook_public(nb):
            continue
        for sa_edge in graph.outgoing(nb.id, {EdgeType.USES_SERVICE_ACCOUNT}):
            sa = graph.nodes.get(sa_edge.target_id)
            if sa is None:
                continue
            for st_edge in graph.outgoing(sa.id, {EdgeType.ACCESSES_STORAGE}):
                bucket = graph.nodes.get(st_edge.target_id)
                if bucket is None or bucket.resource_type != "google_storage_bucket":
                    continue
                findings.append(
                    Finding(
                        rule_id=INF_CHN_001.rule_id,
                        title=INF_CHN_001.title,
                        severity=INF_CHN_001.severity,
                        provider=CloudProvider.GCP,
                        resource_id=nb.id,
                        resource_address=nb.address,
                        resource_type=nb.resource_type,
                        location=nb.location,
                        compliance=INF_CHN_001.compliance,
                        description=INF_CHN_001.description,
                        evidence=f"Public GCP notebook -> {sa.address} -> {bucket.address}",
                        remediation=INF_CHN_001.remediation,
                        chain_nodes=[nb.address, sa.address, bucket.address],
                        chain_edges=[
                            f"{nb.address} --uses_service_account--> {sa.address}",
                            f"{sa.address} --accesses_storage--> {bucket.address}",
                        ],
                    )
                )
    return findings


def _eval_chn_002(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for agent in graph.get_by_type("aws_bedrockagent_agent"):
        guardrail = unwrap_single_block(agent.attributes.get("guardrail_configuration"))
        if guardrail is not None and as_str(guardrail.get("guardrail_identifier")):
            continue
        for role_edge in graph.outgoing(agent.id, {EdgeType.ASSUMES_ROLE}):
            role = graph.nodes.get(role_edge.target_id)
            if role is None:
                continue
            has_tool, pol, ev = role_has_broad_tool_execution(role, graph)
            if not has_tool or pol is None:
                continue
            findings.append(
                Finding(
                    rule_id=INF_CHN_002.rule_id,
                    title=INF_CHN_002.title,
                    severity=INF_CHN_002.severity,
                    provider=CloudProvider.AWS,
                    resource_id=agent.id,
                    resource_address=agent.address,
                    resource_type=agent.resource_type,
                    location=agent.location,
                    compliance=INF_CHN_002.compliance,
                    description=INF_CHN_002.description,
                    evidence=f"Unprotected agent -> {role.address} -> {ev}",
                    remediation=INF_CHN_002.remediation,
                    chain_nodes=[agent.address, role.address, pol.address],
                    chain_edges=[
                        f"{agent.address} --assumes_role--> {role.address}",
                        f"{role.address} --attaches_policy--> {pol.address}",
                    ],
                )
            )
    return findings


def _eval_chn_003(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    # Docker Compose / K8s Vector DB exposed + no auth + no TLS linked to LLM service.
    for vdb in graph.get_by_type(
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ):
        if not is_vector_db(vdb):
            continue
        exposed, exp_ev = is_publicly_exposed_workload(vdb, graph)
        if not exposed:
            continue
        unauth, auth_ev = is_vector_db_unauthenticated(vdb)
        no_tls, tls_ev = is_vector_db_without_tls(vdb)
        if not (unauth and no_tls):
            continue

        linked_llms: list[ResourceNode] = []
        seen_llm_ids: set[str] = set()
        for edge in graph.incoming(vdb.id, {EdgeType.CONNECTS_TO}):
            src = graph.nodes.get(edge.source_id)
            if src is not None and is_llm_runtime(src) and src.id not in seen_llm_ids:
                seen_llm_ids.add(src.id)
                linked_llms.append(src)
        # In K8s, LLM workload may connect to the Vector DB's Service rather than Deployment.
        for svc_edge in graph.incoming(vdb.id, {EdgeType.EXPOSES_WORKLOAD}):
            svc = graph.nodes.get(svc_edge.source_id)
            if svc is None:
                continue
            for conn_edge in graph.incoming(svc.id, {EdgeType.CONNECTS_TO}):
                src = graph.nodes.get(conn_edge.source_id)
                if src is not None and is_llm_runtime(src) and src.id not in seen_llm_ids:
                    seen_llm_ids.add(src.id)
                    linked_llms.append(src)

        if not linked_llms:
            continue
        for llm in linked_llms:
            findings.append(
                Finding(
                    rule_id=INF_CHN_003.rule_id,
                    title=INF_CHN_003.title,
                    severity=INF_CHN_003.severity,
                    provider=vdb.provider,
                    resource_id=vdb.id,
                    resource_address=vdb.address,
                    resource_type=vdb.resource_type,
                    location=vdb.location,
                    compliance=INF_CHN_003.compliance,
                    description=INF_CHN_003.description,
                    evidence=f"{vdb.address} ({exp_ev}; {auth_ev}; {tls_ev}) <-- {llm.address}",
                    remediation=INF_CHN_003.remediation,
                    chain_nodes=[vdb.address, llm.address],
                    chain_edges=[
                        f"{llm.address} --connects_to--> {vdb.address} (no auth, no TLS, public)",
                    ],
                )
            )

    # AWS Bedrock Knowledge Base -> OpenSearch Serverless with AllowFromPublic + AWSOwnedKey.
    for kb in graph.get_by_type("aws_bedrockagent_knowledge_base"):
        for col_edge in graph.outgoing(kb.id, {EdgeType.CONNECTS_TO}):
            col = graph.nodes.get(col_edge.target_id)
            if col is None or col.resource_type != "aws_opensearchserverless_collection":
                continue
            is_public_net = False
            is_weak_enc = False
            pol_addrs: list[str] = []
            for pe in graph.outgoing(col.id, {EdgeType.REFERENCES}):
                pol = graph.nodes.get(pe.target_id)
                if pol is None or pol.resource_type != "aws_opensearchserverless_security_policy":
                    continue
                ptype = (as_str(pol.attributes.get("type")) or "").lower()
                doc = parse_embedded_policy_doc(pol.attributes.get("policy"))
                raw_str = str(pol.attributes.get("policy", ""))
                if ptype == "network" and (
                    (doc is not None and doc.get("AllowFromPublic") is True)
                    or '"AllowFromPublic": true' in raw_str.replace(":true", ": true")
                ):
                    is_public_net = True
                    pol_addrs.append(pol.address)
                if ptype == "encryption" and (
                    (doc is not None and doc.get("AWSOwnedKey") is True)
                    or '"AWSOwnedKey": true' in raw_str.replace(":true", ": true")
                ):
                    is_weak_enc = True
                    pol_addrs.append(pol.address)
            if is_public_net and is_weak_enc:
                findings.append(
                    Finding(
                        rule_id=INF_CHN_003.rule_id,
                        title=INF_CHN_003.title,
                        severity=INF_CHN_003.severity,
                        provider=CloudProvider.AWS,
                        resource_id=kb.id,
                        resource_address=kb.address,
                        resource_type=kb.resource_type,
                        location=kb.location,
                        compliance=INF_CHN_003.compliance,
                        description=INF_CHN_003.description,
                        evidence=f"{kb.address} -> {col.address} with public network and AWS-owned encryption policy",
                        remediation=INF_CHN_003.remediation,
                        chain_nodes=[kb.address, col.address, *pol_addrs],
                        chain_edges=[
                            f"{kb.address} --connects_to--> {col.address}",
                            *[f"{col.address} --governed_by--> {pa}" for pa in pol_addrs],
                        ],
                    )
                )
    return findings


def _eval_chn_004(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for node in graph.get_by_type(
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ):
        if not is_llm_runtime(node):
            continue
        exposed, exp_ev = is_publicly_exposed_workload(node, graph)
        if not exposed:
            continue
        secrets = find_hardcoded_secrets(node)
        if not secrets:
            continue
        exposing_nodes = [
            src.address
            for edge in graph.incoming(node.id, {EdgeType.EXPOSES_WORKLOAD})
            if (src := graph.nodes.get(edge.source_id)) is not None
        ]
        chain_nodes = [*exposing_nodes, node.address] if exposing_nodes else [node.address]
        chain_edges = (
            [f"{addr} --exposes--> {node.address}" for addr in exposing_nodes]
            + [f"{node.address} --embeds_secret--> {'; '.join(secrets)}"]
        )
        findings.append(
            Finding(
                rule_id=INF_CHN_004.rule_id,
                title=INF_CHN_004.title,
                severity=INF_CHN_004.severity,
                provider=node.provider,
                resource_id=node.id,
                resource_address=node.address,
                resource_type=node.resource_type,
                location=node.location,
                compliance=INF_CHN_004.compliance,
                description=INF_CHN_004.description,
                evidence=f"{exp_ev} AND {'; '.join(secrets)}",
                remediation=INF_CHN_004.remediation,
                chain_nodes=chain_nodes,
                chain_edges=chain_edges,
            )
        )
    return findings


def _is_privileged_container_node(node: ResourceNode) -> tuple[bool, str]:
    reasons: list[str] = []
    if node.resource_type == "docker_compose_service":
        if node.attributes.get("privileged") is True:
            reasons.append("privileged: true")
        user_val = str(node.attributes.get("user") or "").strip()
        if user_val in {"0", "root", "0:0"}:
            reasons.append(f"user: {user_val}")
        for vol in node.attributes.get("volumes", []):
            if isinstance(vol, str) and "/var/run/docker.sock" in vol:
                reasons.append("mounts /var/run/docker.sock")
    elif node.resource_type.startswith("k8s_"):
        if bool(node.metadata.get("host_network")):
            reasons.append("hostNetwork: true")
        pod_sc = node.metadata.get("pod_security_context", {})
        if isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0:
            reasons.append("pod runAsUser: 0")
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            sc = c.get("securityContext", {})
            if isinstance(sc, dict):
                if sc.get("privileged") is True:
                    reasons.append(f"container '{c.get('name')}' privileged: true")
                if sc.get("runAsUser") == 0:
                    reasons.append(f"container '{c.get('name')}' runAsUser: 0")
        for vol in node.metadata.get("volumes", []):
            if isinstance(vol, dict):
                hp = vol.get("hostPath")
                if isinstance(hp, dict):
                    p = str(hp.get("path", "")).strip()
                    if p in {"/var/run/docker.sock", "/etc", "/", "/proc", "/sys", "/root"}:
                        reasons.append(f"hostPath: {p}")
    return (bool(reasons), "; ".join(dict.fromkeys(reasons)))


def _eval_chn_005(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for wf in graph.get_by_type("github_actions_workflow"):
        is_pr_oidc, wf_ev = is_untrusted_pr_target_oidc_workflow(wf)
        if not is_pr_oidc:
            continue
        for role_edge in graph.outgoing(wf.id, {EdgeType.ASSUMES_ROLE}):
            role = graph.nodes.get(role_edge.target_id)
            if role is None:
                continue
            broad_trust, trust_ev = has_broad_github_oidc_trust(role, graph)
            if not broad_trust:
                continue
            has_storage, pol_list, storage_ev = role_has_broad_storage_access(role, graph)
            has_tool, tool_pol, tool_ev = role_has_broad_tool_execution(role, graph)
            if not (has_storage or has_tool):
                continue
            pol_node = tool_pol if tool_pol is not None else (pol_list[0] if pol_list else None)
            pol_ev = tool_ev or storage_ev
            chain_nodes = [wf.address, role.address]
            chain_edges = [f"{wf.address} --oidc_assumes_role--> {role.address} ({trust_ev})"]
            if pol_node is not None:
                chain_nodes.append(pol_node.address)
                chain_edges.append(f"{role.address} --attaches_policy--> {pol_node.address}")
            findings.append(
                Finding(
                    rule_id=INF_CHN_005.rule_id,
                    title=INF_CHN_005.title,
                    severity=INF_CHN_005.severity,
                    provider=CloudProvider.MULTI,
                    resource_id=wf.id,
                    resource_address=wf.address,
                    resource_type=wf.resource_type,
                    location=wf.location,
                    compliance=INF_CHN_005.compliance,
                    description=INF_CHN_005.description,
                    evidence=f"{wf.address} ({wf_ev}) -> {role.address} ({trust_ev}) -> {pol_ev}",
                    remediation=INF_CHN_005.remediation,
                    chain_nodes=chain_nodes,
                    chain_edges=chain_edges,
                )
            )
    return findings


def _eval_chn_006(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for node in graph.get_by_type(
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ):
        exposed, exp_ev = is_publicly_exposed_workload(node, graph)
        if not exposed:
            continue
        unsafe_deser, deser_ev = has_unsafe_deserialization(node)
        unpinned, pin_ev = has_unpinned_model_or_image(node)
        if not (unsafe_deser or unpinned):
            continue
        priv, priv_ev = _is_privileged_container_node(node)
        if not priv:
            continue
        risk_ev = deser_ev if unsafe_deser else pin_ev
        exposing_nodes = [
            src.address
            for edge in graph.incoming(node.id, {EdgeType.EXPOSES_WORKLOAD})
            if (src := graph.nodes.get(edge.source_id)) is not None
        ]
        chain_nodes = [*exposing_nodes, node.address] if exposing_nodes else [node.address]
        chain_edges = (
            [f"{addr} --exposes--> {node.address}" for addr in exposing_nodes]
            + [
                f"{node.address} --unsafe_model_loading--> {risk_ev}",
                f"{node.address} --privileged_runtime--> {priv_ev}",
            ]
        )
        findings.append(
            Finding(
                rule_id=INF_CHN_006.rule_id,
                title=INF_CHN_006.title,
                severity=INF_CHN_006.severity,
                provider=node.provider,
                resource_id=node.id,
                resource_address=node.address,
                resource_type=node.resource_type,
                location=node.location,
                compliance=INF_CHN_006.compliance,
                description=INF_CHN_006.description,
                evidence=f"{exp_ev}; {risk_ev}; {priv_ev}",
                remediation=INF_CHN_006.remediation,
                chain_nodes=chain_nodes,
                chain_edges=chain_edges,
            )
        )
    return findings


def _eval_chn_007(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for gw in graph.nodes.values():
        if gw.resource_type not in {"agentic_gateway", "docker_compose_service", "k8s_deployment", "k8s_pod"}:
            continue
        gw_insecure = bool(_eval_agt_004(gw, graph))
        gw_exposed, exp_ev = is_publicly_exposed_workload(gw, graph)
        if not (gw_insecure or gw_exposed):
            continue
        for edge in graph.outgoing(gw.id, {EdgeType.CONNECTS_TO}):
            mcp = graph.nodes.get(edge.target_id)
            if mcp is None or mcp.resource_type != "agentic_mcp_server":
                continue
            mcp_hits = (
                _eval_agt_001(mcp, graph)
                + _eval_agt_002(mcp, graph)
                + _eval_agt_003(mcp, graph)
            )
            if not mcp_hits:
                continue
            hit_rules = sorted({h.rule_id for h in mcp_hits})
            findings.append(
                Finding(
                    rule_id=INF_CHN_007.rule_id,
                    title=INF_CHN_007.title,
                    severity=INF_CHN_007.severity,
                    provider=CloudProvider.AGENTIC,
                    resource_id=gw.id,
                    resource_address=gw.address,
                    resource_type=gw.resource_type,
                    location=gw.location,
                    compliance=INF_CHN_007.compliance,
                    description=INF_CHN_007.description,
                    evidence=f"{gw.address} ({exp_ev or 'unauthenticated gateway'}) -> {mcp.address} ({', '.join(hit_rules)})",
                    remediation=INF_CHN_007.remediation,
                    chain_nodes=[gw.address, mcp.address],
                    chain_edges=[f"{gw.address} --invokes_mcp_tool--> {mcp.address} ({', '.join(hit_rules)})"],
                )
            )
    return findings


def _eval_chn_008(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for st in graph.get_by_type("terraform_state"):
        st_hits = _eval_stf_001(st, graph)
        if not st_hits:
            continue
        linked_targets: list[ResourceNode] = []
        edge_descs: list[str] = []
        for edge in graph.outgoing(st.id, {EdgeType.REFERENCES}):
            tgt = graph.nodes.get(edge.target_id)
            if tgt is None:
                continue
            if tgt.resource_type == "terraform_backend" and _eval_stf_002(tgt, graph):
                linked_targets.append(tgt)
                edge_descs.append(f"{st.address} --unencrypted_backend--> {tgt.address}")
            elif tgt.resource_type.startswith(("aws_", "google_", "azurerm_")):
                linked_targets.append(tgt)
                edge_descs.append(f"{st.address} --tracks_resource--> {tgt.address}")
        if not linked_targets:
            # Plaintext secrets in tfstate with standalone backend risk still flag chain.
            continue
        chain_nodes = [st.address, *[t.address for t in linked_targets]]
        findings.append(
            Finding(
                rule_id=INF_CHN_008.rule_id,
                title=INF_CHN_008.title,
                severity=INF_CHN_008.severity,
                provider=CloudProvider.MULTI,
                resource_id=st.id,
                resource_address=st.address,
                resource_type=st.resource_type,
                location=st.location,
                compliance=INF_CHN_008.compliance,
                description=INF_CHN_008.description,
                evidence=f"{st_hits[0].evidence}; linked={len(linked_targets)}",
                remediation=INF_CHN_008.remediation,
                chain_nodes=chain_nodes,
                chain_edges=edge_descs,
            )
        )
    return findings


def _eval_chn_009(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for entry in graph.get_by_type("aws_sagemaker_notebook_instance", "aws_bedrockagent_agent"):
        if entry.source is not ResourceSource.CLOUDFORMATION:
            continue
        is_pub = (
            is_sagemaker_notebook_public(entry)
            if entry.resource_type == "aws_sagemaker_notebook_instance"
            else unwrap_single_block(entry.attributes.get("guardrail_configuration")) is None
        )
        if not is_pub:
            continue
        for role_edge in graph.outgoing(entry.id, {EdgeType.ASSUMES_ROLE}):
            role = graph.nodes.get(role_edge.target_id)
            if role is None:
                continue
            has_broad, policies, ev = role_has_broad_storage_access(role, graph)
            if not has_broad:
                continue
            bucket_node: ResourceNode | None = None
            for pol in policies:
                for st_edge in graph.outgoing(pol.id, {EdgeType.ACCESSES_STORAGE}):
                    cand = graph.nodes.get(st_edge.target_id)
                    if cand is not None and cand.resource_type == "aws_s3_bucket":
                        bucket_node = cand
                        break
                if bucket_node is not None:
                    break
            if bucket_node is None:
                continue
            findings.append(
                Finding(
                    rule_id=INF_CHN_009.rule_id,
                    title=INF_CHN_009.title,
                    severity=INF_CHN_009.severity,
                    provider=CloudProvider.AWS,
                    resource_id=entry.id,
                    resource_address=entry.address,
                    resource_type=entry.resource_type,
                    location=entry.location,
                    compliance=INF_CHN_009.compliance,
                    description=INF_CHN_009.description,
                    evidence=f"CloudFormation {entry.address} -> {role.address} ({ev}) -> {bucket_node.address}",
                    remediation=INF_CHN_009.remediation,
                    chain_nodes=[entry.address, role.address, bucket_node.address],
                    chain_edges=[
                        f"{entry.address} --assumes_role--> {role.address}",
                        f"{role.address} --broad_s3_policy--> {bucket_node.address}",
                    ],
                )
            )
    return findings


def _eval_chn_010(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    helm_workloads = [
        n
        for n in graph.get_by_type("k8s_deployment", "k8s_statefulset", "k8s_pod")
        if n.source is ResourceSource.HELM
    ]
    for llm in helm_workloads:
        if not is_llm_runtime(llm):
            continue
        exposed, exp_ev = is_publicly_exposed_workload(llm, graph)
        if not exposed:
            continue
        chart = str(llm.metadata.get("helm_chart", ""))
        for vdb in helm_workloads:
            if vdb.id == llm.id or not is_vector_db(vdb):
                continue
            if str(vdb.metadata.get("helm_chart", "")) != chart:
                continue
            unauth, auth_ev = is_vector_db_unauthenticated(vdb)
            no_tls, tls_ev = is_vector_db_without_tls(vdb)
            if not (unauth or no_tls):
                continue
            findings.append(
                Finding(
                    rule_id=INF_CHN_010.rule_id,
                    title=INF_CHN_010.title,
                    severity=INF_CHN_010.severity,
                    provider=CloudProvider.KUBERNETES,
                    resource_id=llm.id,
                    resource_address=llm.address,
                    resource_type=llm.resource_type,
                    location=llm.location,
                    compliance=INF_CHN_010.compliance,
                    description=INF_CHN_010.description,
                    evidence=f"Helm chart '{chart}': {llm.address} ({exp_ev}) -> {vdb.address} ({auth_ev or tls_ev})",
                    remediation=INF_CHN_010.remediation,
                    chain_nodes=[llm.address, vdb.address],
                    chain_edges=[
                        f"{llm.address} --helm_chart:{chart}--> {vdb.address} (unauth/no-TLS)",
                    ],
                )
            )
    return findings


INF_CHN_011 = RuleMetadata(
    rule_id="INF-CHN-011",
    title="Attack Chain: Code-to-Cloud Prompt-to-Shell-to-Cloud",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["python_ai_app", "python_agent_tool", "dockerfile_image"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "A Python AI agent exposes unrestricted OS/code execution tools or executes LLM output, "
        "is packaged in a root Dockerfile, and deploys to a container/cloud workload with "
        "over-privileged IAM or cloud AI permissions."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove raw shell/REPL tools and direct eval/exec of model outputs.",
            "Set a non-root `USER` in the Dockerfile and apply least-privilege IAM/RBAC.",
        ],
        patch_snippet="USER 10001\n# Replace ShellTool with strict allowlisted tool functions",
    ),
    is_chain_rule=True,
)

INF_CHN_012 = RuleMetadata(
    rule_id="INF-CHN-012",
    title="Attack Chain: Hidden IAM / RBAC Escalation -> AI Crown Jewels",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["aws_iam_role", "google_service_account", "k8s_serviceaccount"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "An exposed or entry workload links to a non-admin IAM Role or Kubernetes ServiceAccount "
        "holding a privilege escalation path (`iam:PassRole`, self-escalation, `sts:AssumeRole`, "
        "GCP token creator, or K8s RBAC escalation) reaching AI/Model/RAG crown jewels."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove escalation primitives or enforce IAM permissions boundaries / least-privilege RBAC.",
            "Isolate entry-point workloads behind private networking and authentication.",
        ],
        patch_snippet="permissions_boundary = aws_iam_policy.ml_boundary.arn",
    ),
    is_chain_rule=True,
)

INF_CHN_013 = RuleMetadata(
    rule_id="INF-CHN-013",
    title="Attack Chain: Poisoned AI Model Supply Chain",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["dockerfile_image", "python_model_loader", "k8s_deployment", "docker_compose_service"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "An unpinned ML base image or model revision is combined with unsafe deserialization "
        "or `trust_remote_code=True` and deployed to a reachable inference service."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin base images by digest and HuggingFace models by 40-char commit SHA.",
            "Use `safetensors` or `torch.load(..., weights_only=True)` and disable `trust_remote_code`.",
        ],
        patch_snippet='weights = torch.load("weights.pt", weights_only=True)',
    ),
    is_chain_rule=True,
)

INF_CHN_014 = RuleMetadata(
    rule_id="INF-CHN-014",
    title="Attack Chain: Cross-Repo Shadow AI & Credential Pivot",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["python_ai_app", "dockerfile_image", "agentic_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "An application, Dockerfile, or MCP config in one repository embeds hardcoded secrets "
        "or unencrypted endpoints and links across repository boundaries to cloud AI or vector "
        "database infrastructure in another repository."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate leaked credentials and move all cross-repo secrets to a central secret manager.",
            "Enforce TLS and authenticated private endpoints between application and infra repos.",
        ],
        patch_snippet='client = OpenAI(api_key=os.environ["OPENAI_API_KEY"], base_url="https://llm.internal/v1")',
    ),
    is_chain_rule=True,
)

INF_CHN_015 = RuleMetadata(
    rule_id="INF-CHN-015",
    title="Attack Chain: Public Unthrottled LLM -> Unbounded GPU Exhaustion",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["k8s_deployment", "k8s_ingress", "agentic_gateway", "docker_compose_service"],
    compliance=ComplianceMapping(owasp_llm=["LLM10"], mitre_atlas=["AML.T0029"]),
    description=(
        "A publicly reachable LLM endpoint or gateway without rate/budget limits is backed by "
        "an unbounded GPU workload or autoscaler, enabling unauthenticated Denial-of-Wallet attacks."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enforce authentication and rate/budget limits (`rpm_limit`, `tpm_limit`, `max_budget`) on the gateway.",
            "Set `maxReplicas` and explicit `resources.limits` (`memory`, `nvidia.com/gpu`) on GPU workloads.",
        ],
        patch_snippet="maxReplicas: 8\n# Add rpm_limit / tpm_limit / max_budget on gateway",
    ),
    is_chain_rule=True,
)


def _eval_chn_011(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    apps = graph.get_by_type("python_ai_app")
    for app in apps:
        # Check for dangerous tool or LLM output execution in app or linked tool nodes
        tool_hit: ResourceNode | None = None
        for edge in graph.outgoing(app.id):
            tgt = graph.nodes.get(edge.target_id)
            if tgt is not None and tgt.resource_type == "python_agent_tool" and _eval_app_003(tgt, graph):
                tool_hit = tgt
                break
        exec_hits = _eval_app_004(app, graph)
        if tool_hit is None and not exec_hits:
            continue

        # Follow code -> dockerfile -> workload -> IAM/cloud
        for d_edge in graph.outgoing(app.id, {EdgeType.PACKAGES_CODE}):
            df = graph.nodes.get(d_edge.target_id)
            if df is None or df.resource_type != "dockerfile_image":
                continue
            if not _eval_dck_001(df, graph):
                continue
            for w_edge in graph.outgoing(df.id, {EdgeType.DEPLOYS_IMAGE}):
                wl = graph.nodes.get(w_edge.target_id)
                if wl is None:
                    continue
                chain_nodes = [app.address]
                chain_edges: list[str] = []
                if tool_hit is not None:
                    chain_nodes.append(tool_hit.address)
                    chain_edges.append(f"{app.address} --tool--> {tool_hit.address}")
                chain_nodes.extend([df.address, wl.address])
                chain_edges.append(f"{app.address} --packaged_in--> {df.address} (USER root)")
                chain_edges.append(f"{df.address} --deploys_image--> {wl.address}")
                findings.append(
                    Finding(
                        rule_id=INF_CHN_011.rule_id,
                        title=INF_CHN_011.title,
                        severity=INF_CHN_011.severity,
                        provider=CloudProvider.MULTI,
                        resource_id=app.id,
                        resource_address=app.address,
                        resource_type=app.resource_type,
                        location=app.location,
                        compliance=INF_CHN_011.compliance,
                        description=INF_CHN_011.description,
                        evidence=(
                            f"{app.address} ({tool_hit.name if tool_hit else 'llm_exec'}) -> "
                            f"{df.address} (root) -> {wl.address}"
                        ),
                        remediation=INF_CHN_011.remediation,
                        chain_nodes=chain_nodes,
                        chain_edges=chain_edges,
                    )
                )
    return findings


def _eval_chn_012(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    esc_edges = [e for e in graph.edges if e.edge_type is EdgeType.ESCALATES_TO]
    seen: set[tuple[str, str]] = set()
    for esc in esc_edges:
        src = graph.nodes.get(esc.source_id)
        tgt = graph.nodes.get(esc.target_id)
        if src is None or tgt is None:
            continue
        key = (src.id, tgt.id)
        if key in seen:
            continue
        # Look for an incoming workload/entry linking into `src`
        incoming = [
            graph.nodes[e.source_id]
            for e in graph.incoming(src.id)
            if e.source_id in graph.nodes
            and e.edge_type in {EdgeType.ASSUMES_ROLE, EdgeType.USES_SERVICE_ACCOUNT, EdgeType.REFERENCES}
        ]
        if not incoming:
            continue
        entry = incoming[0]
        seen.add(key)
        findings.append(
            Finding(
                rule_id=INF_CHN_012.rule_id,
                title=INF_CHN_012.title,
                severity=INF_CHN_012.severity,
                provider=src.provider,
                resource_id=entry.id,
                resource_address=entry.address,
                resource_type=entry.resource_type,
                location=entry.location,
                compliance=INF_CHN_012.compliance,
                description=INF_CHN_012.description,
                evidence=f"{entry.address} -> {src.address} --[{esc.label}]--> {tgt.address}",
                remediation=INF_CHN_012.remediation,
                chain_nodes=[entry.address, src.address, tgt.address],
                chain_edges=[
                    f"{entry.address} --uses--> {src.address}",
                    f"{src.address} --escalates_to ({esc.label})--> {tgt.address}",
                ],
            )
        )
    return findings


def _eval_chn_013(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    # Path A: python_ai_app (with unsafe loader) -> dockerfile (unpinned) -> workload
    for app in graph.get_by_type("python_ai_app"):
        unsafe_loader: ResourceNode | None = None
        for edge in graph.outgoing(app.id):
            tgt = graph.nodes.get(edge.target_id)
            if tgt is not None and tgt.resource_type == "python_model_loader" and (
                _eval_app_001(tgt, graph) or _eval_app_002(tgt, graph)
            ):
                unsafe_loader = tgt
                break
        if unsafe_loader is None:
            continue
        for d_edge in graph.outgoing(app.id, {EdgeType.PACKAGES_CODE}):
            df = graph.nodes.get(d_edge.target_id)
            if df is None or not _eval_dck_002(df, graph):
                continue
            findings.append(
                Finding(
                    rule_id=INF_CHN_013.rule_id,
                    title=INF_CHN_013.title,
                    severity=INF_CHN_013.severity,
                    provider=CloudProvider.MULTI,
                    resource_id=app.id,
                    resource_address=app.address,
                    resource_type=app.resource_type,
                    location=unsafe_loader.location,
                    compliance=INF_CHN_013.compliance,
                    description=INF_CHN_013.description,
                    evidence=f"Unsafe loader {unsafe_loader.name} packaged in unpinned {df.address} ({df.attributes.get('base_image')})",
                    remediation=INF_CHN_013.remediation,
                    chain_nodes=[unsafe_loader.address, app.address, df.address],
                    chain_edges=[
                        f"{app.address} --loads_model--> {unsafe_loader.address}",
                        f"{app.address} --packaged_in--> {df.address} (unpinned image)",
                    ],
                )
            )
    # Path B: K8s/Docker workload directly having unpinned image/model + unsafe deser
    for node in graph.get_by_type("k8s_deployment", "docker_compose_service"):
        unpinned, up_ev = has_unpinned_model_or_image(node)
        unsafe, us_ev = has_unsafe_deserialization(node)
        if unpinned and unsafe:
            findings.append(
                Finding(
                    rule_id=INF_CHN_013.rule_id,
                    title=INF_CHN_013.title,
                    severity=INF_CHN_013.severity,
                    provider=node.provider,
                    resource_id=node.id,
                    resource_address=node.address,
                    resource_type=node.resource_type,
                    location=node.location,
                    compliance=INF_CHN_013.compliance,
                    description=INF_CHN_013.description,
                    evidence=f"{node.address}: {up_ev}; {us_ev}",
                    remediation=INF_CHN_013.remediation,
                    chain_nodes=[node.address],
                    chain_edges=[f"{node.address} --supply_chain--> unpinned+unsafe_deser"],
                )
            )
    return findings


def _eval_chn_014(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for edge in graph.edges:
        src = graph.nodes.get(edge.source_id)
        tgt = graph.nodes.get(edge.target_id)
        if src is None or tgt is None:
            continue
        if not src.repo_root or not tgt.repo_root or src.repo_root == tgt.repo_root:
            continue
        pair = (src.id, tgt.id)
        if pair in seen:
            continue
        src_risky = bool(
            (src.resource_type == "python_ai_app" and (src.attributes.get("hardcoded_secrets") or src.attributes.get("plaintext_urls") or src.attributes.get("tls_bypasses")))
            or (src.resource_type == "agentic_mcp_server" and (_eval_agt_001(src, graph) or _eval_agt_003(src, graph)))
            or find_hardcoded_secrets(src)
        )
        tgt_cloud_or_vdb = bool(
            is_vector_db(tgt)
            or tgt.resource_type.startswith(("aws_", "google_", "azurerm_", "k8s_"))
        )
        if src_risky and tgt_cloud_or_vdb:
            seen.add(pair)
            findings.append(
                Finding(
                    rule_id=INF_CHN_014.rule_id,
                    title=INF_CHN_014.title,
                    severity=INF_CHN_014.severity,
                    provider=CloudProvider.MULTI,
                    resource_id=src.id,
                    resource_address=src.address,
                    resource_type=src.resource_type,
                    location=src.location,
                    compliance=INF_CHN_014.compliance,
                    description=INF_CHN_014.description,
                    evidence=f"Cross-repo link ({src.repo_root} -> {tgt.repo_root}): {src.address} --[{edge.label}]--> {tgt.address}",
                    remediation=INF_CHN_014.remediation,
                    chain_nodes=[src.address, tgt.address],
                    chain_edges=[
                        f"[{src.repo_root}] {src.address} --{edge.label}--> [{tgt.repo_root}] {tgt.address}",
                    ],
                )
            )
    return findings


def _eval_chn_015(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    unbounded_hpas = [
        h for h in graph.get_by_type("k8s_horizontalpodautoscaler", "aws_appautoscaling_target", "aws_eks_node_group")
        if _eval_fin_001(h, graph)
    ]
    for node in graph.nodes.values():
        if not (is_llm_runtime(node) or node.resource_type == "agentic_gateway"):
            continue
        exposed, exp_ev = is_publicly_exposed_workload(node, graph)
        if node.resource_type == "agentic_gateway":
            exposed = bool(_eval_agt_004(node, graph))
            exp_ev = "exposed AI gateway without auth"
        if not exposed:
            continue
        if not _eval_fin_002(node, graph):
            continue
        # Match an unbounded HPA/node group in same scope or same name prefix
        scope = str(node.metadata.get("scope", "."))
        matched_hpa = next(
            (h for h in unbounded_hpas if str(h.metadata.get("scope", ".")) == scope),
            None,
        )
        # Also detect missing GPU/memory resource limits on K8s deployment directly
        missing_limits = False
        if node.resource_type == "k8s_deployment":
            for c in node.metadata.get("containers", []):
                if isinstance(c, dict):
                    lims = c.get("resources", {}).get("limits", {}) if isinstance(c.get("resources"), dict) else {}
                    if not isinstance(lims, dict) or not lims.get("memory"):
                        missing_limits = True
                        break
        if matched_hpa is not None or missing_limits:
            target_desc = matched_hpa.address if matched_hpa is not None else f"{node.address} (missing resource limits)"
            chain_nodes = [node.address, matched_hpa.address] if matched_hpa is not None else [node.address]
            findings.append(
                Finding(
                    rule_id=INF_CHN_015.rule_id,
                    title=INF_CHN_015.title,
                    severity=INF_CHN_015.severity,
                    provider=node.provider,
                    resource_id=node.id,
                    resource_address=node.address,
                    resource_type=node.resource_type,
                    location=node.location,
                    compliance=INF_CHN_015.compliance,
                    description=INF_CHN_015.description,
                    evidence=f"Public unthrottled {node.address} ({exp_ev}) backed by unbounded {target_desc}",
                    remediation=INF_CHN_015.remediation,
                    chain_nodes=chain_nodes,
                    chain_edges=[f"{node.address} --unthrottled_gpu--> {target_desc}"],
                )
            )
    return findings


INF_CHN_016 = RuleMetadata(
    rule_id="INF-CHN-016",
    title="Attack Chain: Tainted Prompt/Agent SSRF -> IMDSv1 Compute -> IAM Theft",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["python_ai_app", "aws_instance", "aws_launch_template"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A Python AI application with an unsanitized SSRF taint flow (`INF-SUP-001`) shares a "
        "stack with cloud compute allowing IMDSv1 (`INF-NET-004`), enabling prompt-driven theft "
        "of IAM instance credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Validate outbound URLs against an explicit host allowlist blocking `169.254.169.254`.",
            "Enforce IMDSv2 (`metadata_options { http_tokens = \"required\" }`).",
        ],
        patch_snippet='metadata_options { http_tokens = "required" }',
    ),
    is_chain_rule=True,
)

INF_CHN_017 = RuleMetadata(
    rule_id="INF-CHN-017",
    title="Attack Chain: TS/JS Exposed Key or Unauth MCP Server -> Backend AI Pivot",
    severity=Severity.CRITICAL,
    provider=CloudProvider.TYPESCRIPT,
    target_types=["ts_ai_app", "ts_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "A TypeScript/Next.js AI app exposing client credentials (`INF-TS-001`) or an "
        "unauthenticated/shell-exec MCP server (`INF-TS-002`/`INF-TS-004`) creates a direct "
        "pivot into backend AI, vector, or cloud infrastructure."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove browser-exposed keys and move LLM calls behind authenticated server endpoints.",
            "Require auth on remote MCP HTTP/SSE servers and eliminate shell execution.",
        ],
        patch_snippet='app.use("/sse", requireBearerAuth);\napp.listen(3000, "127.0.0.1");',
    ),
    is_chain_rule=True,
)

INF_CHN_018 = RuleMetadata(
    rule_id="INF-CHN-018",
    title="Attack Chain: Public Pod in Open Namespace -> Lateral Movement -> Internal AI/Vector DB",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["k8s_deployment", "k8s_statefulset"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A publicly exposed pod runs in a Kubernetes namespace lacking a default-deny ingress "
        "`NetworkPolicy` (`INF-NET-002`), enabling lateral movement directly to internal Vector "
        "DB, Ray, or Ollama workloads."
    ),
    remediation=RemediationPatch(
        steps=[
            "Deploy a namespace default-deny ingress `NetworkPolicy` and allowlist only required pod traffic.",
        ],
        patch_snippet="spec:\n  podSelector: {}\n  policyTypes: [Ingress]",
    ),
    is_chain_rule=True,
)

INF_CHN_019 = RuleMetadata(
    rule_id="INF-CHN-019",
    title="Attack Chain: Poisoned Chat Template / Pickle Weight -> RCE -> Unrestricted Egress",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["model_artifact_config", "model_weight_artifact", "python_model_loader"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A poisoned Jinja2 chat template (`INF-SUP-003`) or legacy pickle weight artifact "
        "(`INF-SUP-005`) executes alongside unrestricted outbound egress (`INF-NET-003`), "
        "allowing RCE payloads to exfiltrate secrets or model data."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace unsafe templates/pickle weights with sandboxed Jinja2 and `.safetensors`.",
            "Apply default-deny egress `NetworkPolicy` or restricted SG egress rules.",
        ],
        patch_snippet='from safetensors.torch import load_file\n# + default-deny egress NetworkPolicy',
    ),
    is_chain_rule=True,
)

INF_CHN_020 = RuleMetadata(
    rule_id="INF-CHN-020",
    title="Attack Chain: Open Cloud Firewall/SG + Public RAG DB -> AI Data Exfiltration",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["aws_security_group", "aws_db_instance", "aws_opensearch_domain"],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "A cloud Security Group/Firewall exposing AI/DB ports to `0.0.0.0/0` (`INF-NET-001`) "
        "combines with a publicly accessible managed RAG/Vector database (`INF-NET-005`), "
        "allowing direct internet extraction or poisoning of AI data."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove `0.0.0.0/0` ingress rules on AI/DB ports.",
            "Set `publicly_accessible = false` and restrict databases to private subnets.",
        ],
        patch_snippet='publicly_accessible = false\ncidr_blocks = ["10.0.0.0/16"]',
    ),
    is_chain_rule=True,
)


def _eval_chn_016(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    imds_hosts = [
        n for n in graph.get_by_type("aws_instance", "aws_launch_template")
        if _eval_net_004(n, graph)
    ]
    if not imds_hosts:
        return []
    for app in graph.get_by_type("python_ai_app"):
        ssrf_hits = _eval_sup_001(app, graph)
        if not ssrf_hits:
            continue
        scope = str(app.metadata.get("scope", "."))
        host = next((h for h in imds_hosts if str(h.metadata.get("scope", ".")) == scope), None)
        if host is None:
            continue
        findings.append(
            Finding(
                rule_id=INF_CHN_016.rule_id,
                title=INF_CHN_016.title,
                severity=INF_CHN_016.severity,
                provider=CloudProvider.MULTI,
                resource_id=app.id,
                resource_address=app.address,
                resource_type=app.resource_type,
                location=ssrf_hits[0].location,
                compliance=INF_CHN_016.compliance,
                description=INF_CHN_016.description,
                evidence=f"Tainted SSRF in {app.address} -> IMDSv1 host {host.address}",
                remediation=INF_CHN_016.remediation,
                chain_nodes=[app.address, host.address],
                chain_edges=[f"{app.address} --ssrf_to_imds--> {host.address} (IMDSv1)"],
                taint_trace=ssrf_hits[0].taint_trace,
            )
        )
    return findings


def _eval_chn_017(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for node in graph.get_by_type("ts_ai_app", "ts_mcp_server"):
        ts1 = _eval_ts_001(node, graph)
        ts2 = _eval_ts_002(node, graph)
        ts4 = _eval_ts_004(node, graph)
        if not (ts1 or ts2 or ts4):
            continue
        # Trigger when MCP server is unauth + exec, or TS app exposes key/exec in same scope as backend AI/MCP
        scope = str(node.metadata.get("scope", "."))
        peer = next(
            (
                other
                for other in graph.nodes.values()
                if other.id != node.id
                and str(other.metadata.get("scope", ".")) == scope
                and (
                    other.resource_type in {"ts_mcp_server", "ts_ai_app", "agentic_mcp_server"}
                    or is_vector_db(other)
                    or other.resource_type.startswith(("aws_", "google_", "azurerm_", "k8s_"))
                )
            ),
            None,
        )
        if (ts2 and ts4) or peer is not None:
            reasons = [r.rule_id for r in [*ts1[:1], *ts2[:1], *ts4[:1]]]
            chain_nodes = [node.address, peer.address] if peer is not None else [node.address]
            edge_desc = (
                f"{node.address} --ts_pivot ({','.join(reasons)})--> {peer.address}"
                if peer is not None
                else f"{node.address} --unauth_mcp_exec--> host"
            )
            findings.append(
                Finding(
                    rule_id=INF_CHN_017.rule_id,
                    title=INF_CHN_017.title,
                    severity=INF_CHN_017.severity,
                    provider=CloudProvider.TYPESCRIPT,
                    resource_id=node.id,
                    resource_address=node.address,
                    resource_type=node.resource_type,
                    location=node.location,
                    compliance=INF_CHN_017.compliance,
                    description=INF_CHN_017.description,
                    evidence=f"{node.address} ({', '.join(reasons)}) pivots to {peer.address if peer else 'host shell'}",
                    remediation=INF_CHN_017.remediation,
                    chain_nodes=chain_nodes,
                    chain_edges=[edge_desc],
                )
            )
    return findings


def _eval_chn_018(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for edge in graph.edges:
        if edge.edge_type is not EdgeType.LATERAL_MOVEMENT:
            continue
        src = graph.nodes.get(edge.source_id)
        tgt = graph.nodes.get(edge.target_id)
        if src is None or tgt is None:
            continue
        if not _eval_net_002(tgt, graph):
            continue
        key = (src.id, tgt.id)
        if key in seen:
            continue
        seen.add(key)
        ns = str(tgt.metadata.get("namespace", "default"))
        findings.append(
            Finding(
                rule_id=INF_CHN_018.rule_id,
                title=INF_CHN_018.title,
                severity=INF_CHN_018.severity,
                provider=CloudProvider.KUBERNETES,
                resource_id=src.id,
                resource_address=src.address,
                resource_type=src.resource_type,
                location=src.location,
                compliance=INF_CHN_018.compliance,
                description=INF_CHN_018.description,
                evidence=f"Public {src.address} -> lateral movement in ns '{ns}' (no default-deny NetworkPolicy) -> {tgt.address}",
                remediation=INF_CHN_018.remediation,
                chain_nodes=[src.address, tgt.address],
                chain_edges=[f"{src.address} --lateral_movement ({ns})--> {tgt.address}"],
            )
        )
    return findings


def _eval_chn_019(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    egress_open = [
        n for n in graph.get_by_type("k8s_deployment", "k8s_statefulset", "aws_security_group", "aws_security_group_rule")
        if _eval_net_003(n, graph)
    ]
    if not egress_open:
        return []
    artifacts = [
        n for n in graph.get_by_type("model_artifact_config", "model_weight_artifact", "python_model_loader")
        if _eval_sup_003(n, graph) or _eval_sup_005(n, graph)
    ]
    for art in artifacts:
        scope = str(art.metadata.get("scope", "."))
        eg = next((e for e in egress_open if str(e.metadata.get("scope", ".")) == scope), None)
        if eg is None:
            continue
        findings.append(
            Finding(
                rule_id=INF_CHN_019.rule_id,
                title=INF_CHN_019.title,
                severity=INF_CHN_019.severity,
                provider=CloudProvider.MULTI,
                resource_id=art.id,
                resource_address=art.address,
                resource_type=art.resource_type,
                location=art.location,
                compliance=INF_CHN_019.compliance,
                description=INF_CHN_019.description,
                evidence=f"Unsafe model artifact {art.address} paired with unrestricted egress on {eg.address}",
                remediation=INF_CHN_019.remediation,
                chain_nodes=[art.address, eg.address],
                chain_edges=[f"{art.address} --rce_exfil--> {eg.address} (unrestricted egress)"],
            )
        )
    return findings


def _eval_chn_020(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    open_sgs = [
        n for n in graph.get_by_type("aws_security_group", "aws_security_group_rule", "google_compute_firewall", "azurerm_network_security_group")
        if _eval_net_001(n, graph)
    ]
    pub_dbs = [
        n for n in graph.get_by_type("aws_db_instance", "aws_opensearch_domain", "google_sql_database_instance", "azurerm_postgresql_flexible_server")
        if _eval_net_005(n, graph)
    ]
    for sg in open_sgs:
        scope = str(sg.metadata.get("scope", "."))
        for db in pub_dbs:
            if str(db.metadata.get("scope", ".")) != scope:
                continue
            findings.append(
                Finding(
                    rule_id=INF_CHN_020.rule_id,
                    title=INF_CHN_020.title,
                    severity=INF_CHN_020.severity,
                    provider=db.provider,
                    resource_id=sg.id,
                    resource_address=sg.address,
                    resource_type=sg.resource_type,
                    location=sg.location,
                    compliance=INF_CHN_020.compliance,
                    description=INF_CHN_020.description,
                    evidence=f"Open firewall {sg.address} (0.0.0.0/0 AI/DB ports) exposes public DB {db.address}",
                    remediation=INF_CHN_020.remediation,
                    chain_nodes=[sg.address, db.address],
                    chain_edges=[f"{sg.address} --0.0.0.0/0_exposes--> {db.address}"],
                )
            )
    return findings


INF_CHN_021 = RuleMetadata(
    rule_id="INF-CHN-021",
    title="Attack Chain: Indirect Prompt Injection -> Auto-Approved Destructive Agent Tool",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AGENTIC,
    target_types=["prompt_template", "agent_config"],
    compliance=ComplianceMapping(owasp_llm=["LLM01"], mitre_atlas=["AML.T0051"]),
    description=(
        "An unframed system prompt template (`INF-PRM-001`) drives an agent configured with "
        "auto-approval on destructive tools (`INF-PRM-003` or `INF-APP-003`), enabling indirect "
        "prompt injection to trigger unapproved shell, database, or cloud mutations."
    ),
    remediation=RemediationPatch(
        steps=[
            "Frame untrusted RAG/user inputs with explicit delimiters and instructions.",
            "Enable human-in-the-loop approval and remove raw destructive tools.",
        ],
        patch_snippet='human_input_mode: "ALWAYS"\n# + wrap untrusted context in <data> tags',
    ),
    is_chain_rule=True,
)

INF_CHN_022 = RuleMetadata(
    rule_id="INF-CHN-022",
    title="Attack Chain: Leaked CI/Repo AI Credential -> Cloud AI or Registry Takeover",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["secret_leak", "gitlab_ci_pipeline", "bitbucket_pipeline"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A high-entropy leaked AI/cloud credential (`INF-SEC-001`) or exposed GitLab/Bitbucket "
        "CI secret (`INF-SEC-002`) sits in the same stack as cloud AI, Pulumi, or model assets, "
        "enabling direct credential takeover."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate leaked credentials immediately and migrate CI variables to masked/protected secret stores.",
        ],
        patch_snippet="masked: true\nprotected: true",
    ),
    is_chain_rule=True,
)

INF_CHN_023 = RuleMetadata(
    rule_id="INF-CHN-023",
    title="Attack Chain: Unauthenticated MLflow/MinIO -> Model Poisoning -> Reachable LLM",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["docker_compose_service", "k8s_deployment", "k8s_statefulset"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "An exposed MLflow, MinIO, ClearML, or W&B experiment store without auth/TLS "
        "(`INF-DAT-002`) shares a deployment stack with an LLM inference workload, enabling "
        "upstream model or artifact poisoning."
    ),
    remediation=RemediationPatch(
        steps=[
            "Isolate ML experiment/artifact stores behind private networks, authentication, and TLS.",
        ],
        patch_snippet='command: ["mlflow", "server", "--host", "127.0.0.1", "--app-name", "basic-auth"]',
    ),
    is_chain_rule=True,
)

INF_CHN_024 = RuleMetadata(
    rule_id="INF-CHN-024",
    title="Attack Chain: Pulumi Over-Privileged AI Stack -> Exposed Service -> Data Exfiltration",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["pulumi_resource"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "A Pulumi stack combines an insecure public AI workload or wildcard IAM policy with an "
        "unencrypted/public storage bucket (`INF-SEC-003`), forming a multi-hop data exfiltration path."
    ),
    remediation=RemediationPatch(
        steps=[
            "Disable direct internet access, restrict IAM actions/resources, and enable KMS encryption on Pulumi buckets.",
        ],
        patch_snippet='direct_internet_access="Disabled"\nkms_key_id=key.arn',
    ),
    is_chain_rule=True,
)

INF_CHN_025 = RuleMetadata(
    rule_id="INF-CHN-025",
    title="Attack Chain: Unredacted PII RAG Ingestion -> Unmoderated Public LLM -> Data Leak",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["data_pipeline", "agentic_gateway", "docker_compose_service", "k8s_deployment"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0024"]),
    description=(
        "A data ingestion pipeline feeds unredacted PII (`INF-DAT-001`) into a stack exposing "
        "an unmoderated LLM gateway or public endpoint (`INF-DAT-003`), creating sensitive data "
        "extraction risk."
    ),
    remediation=RemediationPatch(
        steps=[
            "Add PII redaction middleware (e.g., Presidio) before embedding/fine-tuning and enable output guardrails.",
        ],
        patch_snippet="guardrails:\n  - name: pii_content_filter\n    mode: post_call",
    ),
    is_chain_rule=True,
)


def _eval_chn_021(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    prompts = [p for p in graph.get_by_type("prompt_template") if _eval_prm_001(p, graph)]
    if not prompts:
        return []
    agents = [a for a in graph.get_by_type("agent_config") if _eval_prm_003(a, graph)]
    tools = [t for t in graph.get_by_type("python_agent_tool") if _eval_app_003(t, graph)]
    for pt in prompts:
        pt_scope = str(pt.metadata.get("scope", "."))
        pt_parent = pt_scope.rsplit("/", 1)[0] if "/" in pt_scope else "."
        target = next(
            (
                a
                for a in [*agents, *tools]
                if str(a.metadata.get("scope", ".")) in {pt_scope, pt_parent}
                or str(a.metadata.get("scope", ".")) == "."
                or pt_scope.startswith(f"{a.metadata.get('scope', '.')}/")
            ),
            None,
        )
        if target is None:
            continue
        findings.append(
            Finding(
                rule_id=INF_CHN_021.rule_id,
                title=INF_CHN_021.title,
                severity=INF_CHN_021.severity,
                provider=CloudProvider.AGENTIC,
                resource_id=pt.id,
                resource_address=pt.address,
                resource_type=pt.resource_type,
                location=pt.location,
                compliance=INF_CHN_021.compliance,
                description=INF_CHN_021.description,
                evidence=f"Unframed prompt {pt.address} drives auto-approved/destructive {target.address}",
                remediation=INF_CHN_021.remediation,
                chain_nodes=[pt.address, target.address],
                chain_edges=[f"{pt.address} --prompt_injection--> {target.address} (destructive tool)"],
            )
        )
    return findings


def _eval_chn_022(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    leaks = [
        n
        for n in graph.get_by_type("secret_leak", "gitlab_ci_pipeline", "bitbucket_pipeline")
        if (n.resource_type == "secret_leak" and _eval_sec_001(n, graph))
        or (n.resource_type in {"gitlab_ci_pipeline", "bitbucket_pipeline"} and _eval_sec_002(n, graph))
    ]
    if not leaks:
        return []
    targets = [
        n
        for n in graph.nodes.values()
        if n.resource_type in {"pulumi_resource", "aws_sagemaker_notebook_instance", "aws_bedrockagent_agent", "aws_s3_bucket", "google_vertex_ai_endpoint", "azurerm_cognitive_account"}
    ]
    for lk in leaks:
        scope = str(lk.metadata.get("scope", "."))
        peer = next((t for t in targets if str(t.metadata.get("scope", ".")) == scope), None)
        if peer is None:
            continue
        findings.append(
            Finding(
                rule_id=INF_CHN_022.rule_id,
                title=INF_CHN_022.title,
                severity=INF_CHN_022.severity,
                provider=CloudProvider.MULTI,
                resource_id=lk.id,
                resource_address=lk.address,
                resource_type=lk.resource_type,
                location=lk.location,
                compliance=INF_CHN_022.compliance,
                description=INF_CHN_022.description,
                evidence=f"Leaked credential/CI exposure {lk.address} unlocks {peer.address}",
                remediation=INF_CHN_022.remediation,
                chain_nodes=[lk.address, peer.address],
                chain_edges=[f"{lk.address} --credential_takeover--> {peer.address}"],
            )
        )
    return findings


def _eval_chn_023(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    stores = [
        n
        for n in graph.get_by_type("docker_compose_service", "k8s_deployment", "k8s_statefulset", "k8s_pod")
        if _eval_dat_002(n, graph)
    ]
    if not stores:
        return []
    llms = [n for n in graph.nodes.values() if is_llm_runtime(n) or n.resource_type == "agentic_gateway"]
    for st in stores:
        scope = str(st.metadata.get("scope", "."))
        llm = next((x for x in llms if x.id != st.id and str(x.metadata.get("scope", ".")) == scope), None)
        chain_nodes = [st.address, llm.address] if llm is not None else [st.address]
        edge_desc = (
            f"{st.address} --artifact_poisoning--> {llm.address}"
            if llm is not None
            else f"{st.address} --unauth_experiment_store--> model registry"
        )
        findings.append(
            Finding(
                rule_id=INF_CHN_023.rule_id,
                title=INF_CHN_023.title,
                severity=INF_CHN_023.severity,
                provider=st.provider,
                resource_id=st.id,
                resource_address=st.address,
                resource_type=st.resource_type,
                location=st.location,
                compliance=INF_CHN_023.compliance,
                description=INF_CHN_023.description,
                evidence=f"Unauthenticated store {st.address}" + (f" poisons {llm.address}" if llm else ""),
                remediation=INF_CHN_023.remediation,
                chain_nodes=chain_nodes,
                chain_edges=[edge_desc],
            )
        )
    return findings


def _eval_chn_024(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    p_nodes = [n for n in graph.get_by_type("pulumi_resource") if _eval_sec_003(n, graph)]
    if not p_nodes:
        return []
    by_scope: dict[str, list[ResourceNode]] = {}
    for n in p_nodes:
        by_scope.setdefault(str(n.metadata.get("scope", ".")), []).append(n)
    for _scope, grp in by_scope.items():
        if len(grp) < 2:
            continue
        entries = [n for n in grp if str(n.attributes.get("canonical_type", "")) in {"aws_sagemaker_notebook_instance", "aws_bedrockagent_agent", "google_vertex_ai_endpoint", "azurerm_cognitive_account"}]
        sinks = [n for n in grp if str(n.attributes.get("canonical_type", "")) in {"aws_s3_bucket", "aws_iam_role_policy", "aws_iam_policy"}]
        if entries and sinks:
            src, tgt = entries[0], sinks[0]
            findings.append(
                Finding(
                    rule_id=INF_CHN_024.rule_id,
                    title=INF_CHN_024.title,
                    severity=INF_CHN_024.severity,
                    provider=src.provider,
                    resource_id=src.id,
                    resource_address=src.address,
                    resource_type=src.resource_type,
                    location=src.location,
                    compliance=INF_CHN_024.compliance,
                    description=INF_CHN_024.description,
                    evidence=f"Pulumi {src.address} -> {tgt.address} (insecure AI + storage/IAM)",
                    remediation=INF_CHN_024.remediation,
                    chain_nodes=[src.address, tgt.address],
                    chain_edges=[f"{src.address} --pulumi_ai_exfil--> {tgt.address}"],
                )
            )
    return findings


def _eval_chn_025(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    pii_pipes = [n for n in graph.get_by_type("data_pipeline") if _eval_dat_001(n, graph)]
    if not pii_pipes:
        return []
    unmod = [
        n
        for n in graph.get_by_type("agentic_gateway", "docker_compose_service", "k8s_deployment")
        if _eval_dat_003(n, graph)
    ]
    for dp in pii_pipes:
        scope = str(dp.metadata.get("scope", "."))
        ep = next((e for e in unmod if str(e.metadata.get("scope", ".")) == scope), None)
        if ep is None:
            continue
        findings.append(
            Finding(
                rule_id=INF_CHN_025.rule_id,
                title=INF_CHN_025.title,
                severity=INF_CHN_025.severity,
                provider=CloudProvider.MULTI,
                resource_id=dp.id,
                resource_address=dp.address,
                resource_type=dp.resource_type,
                location=dp.location,
                compliance=INF_CHN_025.compliance,
                description=INF_CHN_025.description,
                evidence=f"Unredacted PII pipeline {dp.address} feeds unmoderated {ep.address}",
                remediation=INF_CHN_025.remediation,
                chain_nodes=[dp.address, ep.address],
                chain_edges=[f"{dp.address} --unredacted_pii--> {ep.address}"],
            )
        )
    return findings


INF_CHN_026 = RuleMetadata(
    rule_id="INF-CHN-026",
    title="Attack Chain: Cross-File Tainted API/MCP Handler -> Helper Sink -> Cloud Pivot",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["cross_file_taint"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "Untrusted input flows across modules into an imported SSRF/RCE/SQLi sink (`INF-XFL-001`) "
        "inside a stack containing IMDSv1 compute, IAM roles, or RAG/storage resources."
    ),
    remediation=RemediationPatch(
        steps=[
            "Validate untrusted input prior to helper invocation and enforce IMDSv2 / least-privilege IAM.",
        ],
        patch_snippet='metadata_options { http_tokens = "required" }',
    ),
    is_chain_rule=True,
)

INF_CHN_027 = RuleMetadata(
    rule_id="INF-CHN-027",
    title="Attack Chain: Kustomize Overlay Regression -> Privileged AI Pod -> Cluster Risk",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["kustomize_overlay"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "A Kustomize production overlay weakens base workload security (`INF-KST-001`) on an "
        "AI workload deployed alongside cluster RBAC or vector/model resources."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enforce Pod Security Standards (`restricted`) across overlays and remove privileged/hostNetwork patches.",
        ],
        patch_snippet="securityContext:\n  privileged: false\n  runAsNonRoot: true",
    ),
    is_chain_rule=True,
)

INF_CHN_028 = RuleMetadata(
    rule_id="INF-CHN-028",
    title="Attack Chain: Kustomize Plaintext secretGenerator -> Exposed Workload -> AI Takeover",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["kustomize_overlay"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Kustomize overlay embeds plaintext credentials via `secretGenerator` (`INF-KST-002`) "
        "and deploys them into cluster workloads."
    ),
    remediation=RemediationPatch(
        steps=[
            "Migrate `secretGenerator` literals/env files to External Secrets Operator or KMS-backed injection.",
        ],
        patch_snippet="# Replace secretGenerator literals with ExternalSecret CR",
    ),
    is_chain_rule=True,
)

INF_CHN_029 = RuleMetadata(
    rule_id="INF-CHN-029",
    title="Attack Chain: Cross-File Shared Secret Config -> Exposed Agent/MCP Surface",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["cross_file_secret_config"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A shared Python/TypeScript config module exports hardcoded AI/vector credentials "
        "(`INF-XFL-002`) consumed by an exposed API, frontend, or MCP/agent service."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate leaked keys and inject credentials at runtime from a secret manager.",
        ],
        patch_snippet='API_KEY = os.environ["API_KEY"]',
    ),
    is_chain_rule=True,
)

INF_CHN_030 = RuleMetadata(
    rule_id="INF-CHN-030",
    title="Attack Chain: Unpinned Kustomize AI Image -> Unbounded/Exposed Endpoint",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["kustomize_overlay"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A Kustomize `images` transformer overrides a pinned AI/ML image with `:latest` "
        "(`INF-KST-003`) on a workload exposed or lacking strict resource bounds."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin AI/ML image overrides by immutable `sha256` digest and enforce memory/GPU limits.",
        ],
        patch_snippet="images:\n  - name: vllm/vllm-openai\n    digest: sha256:<digest>",
    ),
    is_chain_rule=True,
)


def _eval_chn_026(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    taints = [n for n in graph.get_by_type("cross_file_taint") if _eval_xfl_001(n, graph)]
    if not taints:
        return []
    pivots = graph.get_by_type("aws_instance", "aws_launch_template", "aws_iam_role", "aws_s3_bucket", "k8s_deployment")
    for tn in taints:
        scope = str(tn.metadata.get("scope", "."))
        peer = next((p for p in pivots if str(p.metadata.get("scope", ".")) == scope), None)
        if peer is None:
            continue
        trace = [str(x) for x in tn.attributes.get("taint_trace", [])]
        findings.append(
            Finding(
                rule_id=INF_CHN_026.rule_id,
                title=INF_CHN_026.title,
                severity=INF_CHN_026.severity,
                provider=CloudProvider.MULTI,
                resource_id=tn.id,
                resource_address=tn.address,
                resource_type=tn.resource_type,
                location=tn.location,
                compliance=INF_CHN_026.compliance,
                description=INF_CHN_026.description,
                evidence=f"Cross-file taint {tn.address} pivots to {peer.address}",
                remediation=INF_CHN_026.remediation,
                chain_nodes=[tn.address, peer.address],
                chain_edges=[f"{tn.address} --cross_file_pivot--> {peer.address}"],
                taint_trace=trace,
            )
        )
    return findings


def _eval_chn_027(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for ov in graph.get_by_type("kustomize_overlay"):
        hits = _eval_kst_001(ov, graph)
        if not hits:
            continue
        ov_name = str(ov.metadata.get("kustomize_overlay", ""))
        tgt = next(
            (
                n
                for n in graph.get_by_type("k8s_deployment", "k8s_statefulset", "k8s_pod")
                if str(n.metadata.get("kustomize_overlay", "")) == ov_name
            ),
            None,
        )
        chain_nodes = [ov.address, tgt.address] if tgt is not None else [ov.address]
        edge_desc = f"{ov.address} --weakens_workload--> {tgt.address}" if tgt else f"{ov.address} --regression--> workload"
        findings.append(
            Finding(
                rule_id=INF_CHN_027.rule_id,
                title=INF_CHN_027.title,
                severity=INF_CHN_027.severity,
                provider=CloudProvider.KUBERNETES,
                resource_id=ov.id,
                resource_address=ov.address,
                resource_type=ov.resource_type,
                location=ov.location,
                compliance=INF_CHN_027.compliance,
                description=INF_CHN_027.description,
                evidence=hits[0].evidence,
                remediation=INF_CHN_027.remediation,
                chain_nodes=chain_nodes,
                chain_edges=[edge_desc],
            )
        )
    return findings


def _eval_chn_028(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for ov in graph.get_by_type("kustomize_overlay"):
        hits = _eval_kst_002(ov, graph)
        if not hits:
            continue
        ov_name = str(ov.metadata.get("kustomize_overlay", ""))
        tgt = next(
            (
                n
                for n in graph.get_by_type("k8s_deployment", "k8s_statefulset", "k8s_pod")
                if str(n.metadata.get("kustomize_overlay", "")) == ov_name
            ),
            None,
        )
        chain_nodes = [ov.address, tgt.address] if tgt is not None else [ov.address]
        edge_desc = f"{ov.address} --injects_plaintext_secret--> {tgt.address}" if tgt else f"{ov.address} --plaintext_secret--> cluster"
        findings.append(
            Finding(
                rule_id=INF_CHN_028.rule_id,
                title=INF_CHN_028.title,
                severity=INF_CHN_028.severity,
                provider=CloudProvider.KUBERNETES,
                resource_id=ov.id,
                resource_address=ov.address,
                resource_type=ov.resource_type,
                location=ov.location,
                compliance=INF_CHN_028.compliance,
                description=INF_CHN_028.description,
                evidence=hits[0].evidence,
                remediation=INF_CHN_028.remediation,
                chain_nodes=chain_nodes,
                chain_edges=[edge_desc],
            )
        )
    return findings


def _eval_chn_029(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for sec in graph.get_by_type("cross_file_secret_config"):
        hits = _eval_xfl_002(sec, graph)
        if not hits:
            continue
        scope = str(sec.metadata.get("scope", "."))
        peer = next(
            (
                n
                for n in graph.get_by_type("agentic_mcp_server", "ts_mcp_server", "agentic_gateway", "k8s_deployment", "docker_compose_service")
                if str(n.metadata.get("scope", ".")) == scope
            ),
            None,
        )
        if not sec.attributes.get("is_exposed_consumer") and peer is None:
            continue
        chain_nodes = [sec.address, peer.address] if peer is not None else [sec.address]
        edge_desc = f"{sec.address} --shared_secret_leak--> {peer.address}" if peer else f"{sec.address} --exposed_consumer--> egress"
        findings.append(
            Finding(
                rule_id=INF_CHN_029.rule_id,
                title=INF_CHN_029.title,
                severity=INF_CHN_029.severity,
                provider=sec.provider,
                resource_id=sec.id,
                resource_address=sec.address,
                resource_type=sec.resource_type,
                location=sec.location,
                compliance=INF_CHN_029.compliance,
                description=INF_CHN_029.description,
                evidence=hits[0].evidence,
                remediation=INF_CHN_029.remediation,
                chain_nodes=chain_nodes,
                chain_edges=[edge_desc],
                taint_trace=hits[0].taint_trace,
            )
        )
    return findings


def _eval_chn_030(graph: InfrastructureGraph) -> list[Finding]:
    findings: list[Finding] = []
    for ov in graph.get_by_type("kustomize_overlay"):
        hits = _eval_kst_003(ov, graph)
        if not hits:
            continue
        ov_name = str(ov.metadata.get("kustomize_overlay", ""))
        tgt = next(
            (
                n
                for n in graph.get_by_type("k8s_deployment", "k8s_statefulset", "k8s_pod")
                if str(n.metadata.get("kustomize_overlay", "")) == ov_name
            ),
            None,
        )
        chain_nodes = [ov.address, tgt.address] if tgt is not None else [ov.address]
        edge_desc = f"{ov.address} --unpinned_ai_image--> {tgt.address}" if tgt else f"{ov.address} --unpinned_ai_image--> workload"
        findings.append(
            Finding(
                rule_id=INF_CHN_030.rule_id,
                title=INF_CHN_030.title,
                severity=INF_CHN_030.severity,
                provider=CloudProvider.KUBERNETES,
                resource_id=ov.id,
                resource_address=ov.address,
                resource_type=ov.resource_type,
                location=ov.location,
                compliance=INF_CHN_030.compliance,
                description=INF_CHN_030.description,
                evidence=hits[0].evidence,
                remediation=INF_CHN_030.remediation,
                chain_nodes=chain_nodes,
                chain_edges=[edge_desc],
            )
        )
    return findings


def register_attack_chain_rules(registry: RuleRegistry) -> None:
    """Register all cross-resource attack chain rules (INF-CHN-001 .. INF-CHN-030)."""
    registry.register_chain_rule(INF_CHN_001, _eval_chn_001)
    registry.register_chain_rule(INF_CHN_002, _eval_chn_002)
    registry.register_chain_rule(INF_CHN_003, _eval_chn_003)
    registry.register_chain_rule(INF_CHN_004, _eval_chn_004)
    registry.register_chain_rule(INF_CHN_005, _eval_chn_005)
    registry.register_chain_rule(INF_CHN_006, _eval_chn_006)
    registry.register_chain_rule(INF_CHN_007, _eval_chn_007)
    registry.register_chain_rule(INF_CHN_008, _eval_chn_008)
    registry.register_chain_rule(INF_CHN_009, _eval_chn_009)
    registry.register_chain_rule(INF_CHN_010, _eval_chn_010)
    registry.register_chain_rule(INF_CHN_011, _eval_chn_011)
    registry.register_chain_rule(INF_CHN_012, _eval_chn_012)
    registry.register_chain_rule(INF_CHN_013, _eval_chn_013)
    registry.register_chain_rule(INF_CHN_014, _eval_chn_014)
    registry.register_chain_rule(INF_CHN_015, _eval_chn_015)
    registry.register_chain_rule(INF_CHN_016, _eval_chn_016)
    registry.register_chain_rule(INF_CHN_017, _eval_chn_017)
    registry.register_chain_rule(INF_CHN_018, _eval_chn_018)
    registry.register_chain_rule(INF_CHN_019, _eval_chn_019)
    registry.register_chain_rule(INF_CHN_020, _eval_chn_020)
    registry.register_chain_rule(INF_CHN_021, _eval_chn_021)
    registry.register_chain_rule(INF_CHN_022, _eval_chn_022)
    registry.register_chain_rule(INF_CHN_023, _eval_chn_023)
    registry.register_chain_rule(INF_CHN_024, _eval_chn_024)
    registry.register_chain_rule(INF_CHN_025, _eval_chn_025)
    registry.register_chain_rule(INF_CHN_026, _eval_chn_026)
    registry.register_chain_rule(INF_CHN_027, _eval_chn_027)
    registry.register_chain_rule(INF_CHN_028, _eval_chn_028)
    registry.register_chain_rule(INF_CHN_029, _eval_chn_029)
    registry.register_chain_rule(INF_CHN_030, _eval_chn_030)
