"""Cross-resource multi-hop AI attack chain rules (INF-CHN-001 .. INF-CHN-004)."""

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
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import as_str, parse_embedded_policy_doc, unwrap_single_block
from infera.rules.cicd_ai import (
    has_broad_github_oidc_trust,
    is_untrusted_pr_target_oidc_workflow,
)
from infera.rules.mlops import (
    has_unpinned_model_or_image,
    has_unsafe_deserialization,
)
from infera.rules.registry import RuleRegistry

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


def register_attack_chain_rules(registry: RuleRegistry) -> None:
    """Register all cross-resource attack chain rules (INF-CHN-001 .. INF-CHN-006)."""
    registry.register_chain_rule(INF_CHN_001, _eval_chn_001)
    registry.register_chain_rule(INF_CHN_002, _eval_chn_002)
    registry.register_chain_rule(INF_CHN_003, _eval_chn_003)
    registry.register_chain_rule(INF_CHN_004, _eval_chn_004)
    registry.register_chain_rule(INF_CHN_005, _eval_chn_005)
    registry.register_chain_rule(INF_CHN_006, _eval_chn_006)
