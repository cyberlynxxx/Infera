"""Self-hosted LLM runtime and Kubernetes security rules (INF-K8S-001 .. INF-K8S-003)."""

from __future__ import annotations

from infera.graph.analyzer import (
    find_hardcoded_secrets,
    is_llm_runtime,
    is_publicly_exposed_workload,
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

_SENSITIVE_HOST_PATHS = (
    "/var/run/docker.sock",
    "/etc",
    "/proc",
    "/sys",
    "/root",
)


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


INF_K8S_001 = RuleMetadata(
    rule_id="INF-K8S-001",
    title="Self-Hosted LLM Inference Runtime Publicly Exposed",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=[
        "docker_compose_service",
        "k8s_service",
        "k8s_ingress",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "An LLM inference runtime (Ollama, vLLM, TGI, LiteLLM, Ray, Triton, llama.cpp, "
        "or LocalAI) is exposed on `0.0.0.0`, via a `LoadBalancer`/`NodePort` Service, "
        "or through an Ingress missing TLS or authentication annotations."
    ),
    remediation=RemediationPatch(
        steps=[
            "Bind Docker Compose ports to `127.0.0.1` or place the runtime on an internal network behind an authenticated gateway.",
            "In Kubernetes, use `type: ClusterIP` and enforce TLS plus authentication (OIDC/mTLS/JWT) on Ingress or Gateway.",
        ],
        patch_snippet=(
            "spec:\n"
            "  type: ClusterIP\n"
            "  ports:\n"
            "    - port: 8000\n"
            "      targetPort: 8000"
        ),
    ),
)

INF_K8S_002 = RuleMetadata(
    rule_id="INF-K8S-002",
    title="Privileged or Unsafe Kubernetes AI Workload Configuration",
    severity=Severity.HIGH,
    provider=CloudProvider.KUBERNETES,
    target_types=[
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_daemonset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "A Kubernetes workload runs privileged, as root (`runAsUser: 0`), with "
        "`hostNetwork: true`, or mounts a sensitive `hostPath` (`/var/run/docker.sock`, "
        "`/etc`, `/`), dramatically expanding container-escape blast radius."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `privileged: false`, `allowPrivilegeEscalation: false`, and `runAsNonRoot: true` with a non-zero `runAsUser`.",
            "Disable `hostNetwork` and remove sensitive `hostPath` volume mounts.",
        ],
        patch_snippet=(
            "securityContext:\n"
            "  runAsNonRoot: true\n"
            "  runAsUser: 1000\n"
            "  privileged: false\n"
            "  allowPrivilegeEscalation: false"
        ),
    ),
)

INF_K8S_003 = RuleMetadata(
    rule_id="INF-K8S-003",
    title="Hardcoded AI Provider API Key or Token Detected",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["*"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A plaintext AI provider credential (e.g. `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, "
        "`HF_TOKEN`, `PINECONE_API_KEY`, `COHERE_API_KEY`, `GEMINI_API_KEY`, or key prefix "
        "`sk-`/`hf_`/`AIza`) was detected inside parsed configuration values."
    ),
    remediation=RemediationPatch(
        steps=[
            "Revoke and rotate the exposed credential immediately.",
            "Inject secrets via Kubernetes `secretKeyRef`, Docker secrets/env files, or cloud Secrets Manager / Vault.",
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
)


def _service_or_ingress_targets_llm(
    node: ResourceNode,
    graph: InfrastructureGraph,
) -> bool:
    if is_llm_runtime(node):
        return True
    for edge in graph.outgoing(node.id, {EdgeType.EXPOSES_WORKLOAD}):
        target = graph.nodes.get(edge.target_id)
        if target is None:
            continue
        if is_llm_runtime(target):
            return True
        for sub_edge in graph.outgoing(target.id, {EdgeType.EXPOSES_WORKLOAD}):
            sub_target = graph.nodes.get(sub_edge.target_id)
            if sub_target is not None and is_llm_runtime(sub_target):
                return True
    return False


def _eval_k8s_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _service_or_ingress_targets_llm(node, graph):
        return []
    exposed, evidence = is_publicly_exposed_workload(node, graph)
    if exposed:
        return [_make_finding(INF_K8S_001, node, evidence)]
    return []


def _is_sensitive_host_path(path_value: str) -> bool:
    cleaned = path_value.strip().rstrip("/") or "/"
    if cleaned == "/":
        return True
    return any(cleaned == bad or cleaned.startswith(f"{bad}/") for bad in _SENSITIVE_HOST_PATHS)


def _eval_k8s_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if bool(node.metadata.get("host_network")):
        issues.append("hostNetwork: true")

    pod_sc = node.metadata.get("pod_security_context", {})
    if isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0:
        issues.append("pod securityContext.runAsUser: 0")

    for container in node.metadata.get("containers", []):
        if not isinstance(container, dict):
            continue
        cname = str(container.get("name", "container"))
        sc = container.get("securityContext", {})
        if not isinstance(sc, dict):
            continue
        if sc.get("privileged") is True:
            issues.append(f"container '{cname}' sets privileged: true")
        if sc.get("runAsUser") == 0:
            issues.append(f"container '{cname}' sets runAsUser: 0")

    for vol in node.metadata.get("volumes", []):
        if not isinstance(vol, dict):
            continue
        hp = vol.get("hostPath")
        if isinstance(hp, dict):
            p = str(hp.get("path", ""))
            if p and _is_sensitive_host_path(p):
                issues.append(f"mounts sensitive hostPath: {p}")

    if issues:
        return [_make_finding(INF_K8S_002, node, "; ".join(issues))]
    return []


def _eval_k8s_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hits = find_hardcoded_secrets(node)
    if hits:
        return [_make_finding(INF_K8S_003, node, "; ".join(hits))]
    return []


def register_k8s_llm_rules(registry: RuleRegistry) -> None:
    """Register all self-hosted LLM & Kubernetes rules (INF-K8S-001 .. INF-K8S-003)."""
    registry.register_rule(INF_K8S_001, _eval_k8s_001)
    registry.register_rule(INF_K8S_002, _eval_k8s_002)
    registry.register_rule(INF_K8S_003, _eval_k8s_003)
