"""GPU FinOps & Denial-of-Wallet protection rules (INF-FIN-001 .. INF-FIN-004)."""

from __future__ import annotations

from typing import Any

from infera.graph.analyzer import is_ai_named, is_llm_runtime
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import as_str, unwrap_single_block
from infera.rules.registry import RuleRegistry

_MAX_SAFE_GPU_REPLICAS = 50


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


def _as_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def _is_gpu_workload_node(node: ResourceNode) -> bool:
    text = f"{node.name} {node.attributes}".lower()
    return any(
        tok in text
        for tok in (
            "nvidia.com/gpu",
            "ml.g",
            "ml.p",
            "p4d",
            "p5.",
            "g5.",
            "g6.",
            "a100",
            "h100",
            "gpu",
            "vllm",
            "ollama",
            "tgi",
            "triton",
            "ray",
        )
    )


INF_FIN_001 = RuleMetadata(
    rule_id="INF-FIN-001",
    title="GPU Autoscaler or Node Group Missing Safe Upper Bound",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=[
        "k8s_horizontalpodautoscaler",
        "aws_appautoscaling_target",
        "aws_eks_node_group",
        "google_container_node_pool",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM10"], mitre_atlas=["AML.T0029"]),
    description=(
        "A GPU or LLM inference autoscaler or node group omits its upper scaling cap "
        "(`maxReplicas`, `max_capacity`, `max_size`, or `max_node_count`) or sets it above "
        "the safe guardrail threshold (50), creating Denial-of-Wallet exposure."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set an explicit upper scaling bound matching approved GPU budget capacity.",
            "Pair autoscaling with billing alerts and admission quotas.",
        ],
        patch_snippet="maxReplicas: 8",
    ),
)

INF_FIN_002 = RuleMetadata(
    rule_id="INF-FIN-002",
    title="LLM Gateway or Endpoint Missing Rate Limits or Budget Controls",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["agentic_gateway", "k8s_ingress", "docker_compose_service", "k8s_deployment"],
    compliance=ComplianceMapping(owasp_llm=["LLM10"], mitre_atlas=["AML.T0029"]),
    description=(
        "A shared or public LLM gateway/endpoint lacks rate limits (`rpm_limit`, `tpm_limit`), "
        "budget caps (`max_budget`), Ingress rate-limit annotations, or context-length bounds "
        "(`--max-model-len`), exposing the service to token/compute exhaustion."
    ),
    remediation=RemediationPatch(
        steps=[
            "Configure `rpm_limit`, `tpm_limit`, and `max_budget` on AI gateways (e.g., LiteLLM).",
            "Add Ingress rate-limiting annotations and `--max-model-len` bounds on self-hosted runtimes.",
        ],
        patch_snippet=(
            "litellm_settings:\n"
            "  max_budget: 500\n"
            "  rpm_limit: 120\n"
            "  tpm_limit: 100000"
        ),
    ),
)

INF_FIN_003 = RuleMetadata(
    rule_id="INF-FIN-003",
    title="Interactive ML Compute Instance Missing Idle Auto-Shutdown",
    severity=Severity.MEDIUM,
    provider=CloudProvider.MULTI,
    target_types=[
        "aws_sagemaker_notebook_instance",
        "google_workbench_instance",
        "azurerm_machine_learning_compute_instance",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM10"], mitre_atlas=["AML.T0029"]),
    description=(
        "An interactive SageMaker notebook, Vertex Workbench, or Azure ML compute instance "
        "omits an idle auto-shutdown timeout or lifecycle auto-stop hook, leaving expensive "
        "GPU/ML instances running indefinitely."
    ),
    remediation=RemediationPatch(
        steps=[
            "Configure an idle shutdown timeout (e.g., 30-60 minutes) via platform settings or lifecycle script.",
        ],
        patch_snippet="idle_time_before_shutdown = \"PT30M\"",
    ),
)

INF_FIN_004 = RuleMetadata(
    rule_id="INF-FIN-004",
    title="GPU Training or Fine-Tuning Job Missing Maximum Runtime Cap",
    severity=Severity.MEDIUM,
    provider=CloudProvider.MULTI,
    target_types=[
        "k8s_job",
        "aws_sagemaker_training_job",
        "google_vertex_ai_custom_job",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM10"], mitre_atlas=["AML.T0029"]),
    description=(
        "A GPU training or fine-tuning job omits a maximum execution deadline "
        "(`activeDeadlineSeconds` or `stopping_condition.max_runtime_in_seconds`), allowing "
        "runaway training loops to exhaust GPU budgets."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `activeDeadlineSeconds` on Kubernetes Jobs or `stopping_condition.max_runtime_in_seconds` on cloud training jobs.",
        ],
        patch_snippet="spec:\n  activeDeadlineSeconds: 14400",
    ),
)


def _eval_fin_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    if not (_is_gpu_workload_node(node) or is_ai_named(node.name)):
        return []
    rtype = node.resource_type
    if rtype == "k8s_horizontalpodautoscaler":
        spec = node.attributes.get("spec", {})
        max_rep = _as_int(spec.get("maxReplicas")) if isinstance(spec, dict) else None
        if max_rep is None or max_rep > _MAX_SAFE_GPU_REPLICAS:
            return [
                _make_finding(
                    INF_FIN_001,
                    node,
                    f"HPA maxReplicas={max_rep} (missing or > {_MAX_SAFE_GPU_REPLICAS})",
                )
            ]
    elif rtype == "aws_appautoscaling_target":
        max_cap = _as_int(node.attributes.get("max_capacity"))
        if max_cap is None or max_cap > _MAX_SAFE_GPU_REPLICAS:
            return [
                _make_finding(
                    INF_FIN_001,
                    node,
                    f"max_capacity={max_cap} (missing or > {_MAX_SAFE_GPU_REPLICAS})",
                )
            ]
    elif rtype == "aws_eks_node_group":
        sc = unwrap_single_block(node.attributes.get("scaling_config"))
        max_sz = _as_int(sc.get("max_size")) if isinstance(sc, dict) else None
        if max_sz is None or max_sz > _MAX_SAFE_GPU_REPLICAS:
            return [
                _make_finding(
                    INF_FIN_001,
                    node,
                    f"scaling_config.max_size={max_sz} (missing or > {_MAX_SAFE_GPU_REPLICAS})",
                )
            ]
    elif rtype == "google_container_node_pool":
        auto = unwrap_single_block(node.attributes.get("autoscaling"))
        if isinstance(auto, dict) and auto:
            max_nc = _as_int(auto.get("max_node_count")) or _as_int(auto.get("total_max_node_count"))
            if max_nc is None or max_nc > _MAX_SAFE_GPU_REPLICAS:
                return [
                    _make_finding(
                        INF_FIN_001,
                        node,
                        f"autoscaling.max_node_count={max_nc} (missing or > {_MAX_SAFE_GPU_REPLICAS})",
                    )
                ]
    return []


def _eval_fin_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    rtype = node.resource_type
    if rtype == "agentic_gateway":
        raw_text = str(node.attributes).lower()
        has_budget = any(
            k in raw_text for k in ("rpm_limit", "tpm_limit", "max_budget", "rate_limit", "budget")
        )
        if not has_budget:
            return [
                _make_finding(
                    INF_FIN_002,
                    node,
                    "AI gateway config omits rpm_limit, tpm_limit, and max_budget controls",
                )
            ]
        return []

    if rtype == "k8s_ingress":
        if not (is_llm_runtime(node) or is_ai_named(node.name)):
            return []
        anns = node.metadata.get("annotations", {})
        if isinstance(anns, dict) and any("limit" in str(k).lower() for k in anns):
            return []
        return [
            _make_finding(
                INF_FIN_002,
                node,
                "AI Ingress omits rate-limit annotations (e.g., nginx.ingress.kubernetes.io/limit-rps)",
            )
        ]

    if rtype in {"docker_compose_service", "k8s_deployment"} and is_llm_runtime(node):
        raw_text = str(node.attributes).lower()
        has_limit = any(
            k in raw_text
            for k in ("rpm_limit", "tpm_limit", "max_budget", "max-model-len", "max_model_len", "rate_limit")
        )
        if not has_limit:
            return [
                _make_finding(
                    INF_FIN_002,
                    node,
                    "LLM runtime omits rate/budget limits and --max-model-len bound",
                )
            ]
    return []


def _eval_fin_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    rtype = node.resource_type
    if rtype == "aws_sagemaker_notebook_instance":
        lc = as_str(node.attributes.get("lifecycle_config_name"))
        raw_idle = node.attributes.get("idle_shutdown_timeout")
        if not lc and not raw_idle:
            return [
                _make_finding(
                    INF_FIN_003,
                    node,
                    "SageMaker notebook omits lifecycle_config_name (auto-stop) and idle_shutdown_timeout",
                )
            ]
    elif rtype == "google_workbench_instance":
        gce = unwrap_single_block(node.attributes.get("gce_setup"))
        meta = gce.get("metadata", {}) if isinstance(gce, dict) else {}
        if not (isinstance(meta, dict) and meta.get("idle-timeout-seconds")):
            return [
                _make_finding(
                    INF_FIN_003,
                    node,
                    "Vertex Workbench omits gce_setup.metadata.idle-timeout-seconds",
                )
            ]
    elif (
        rtype == "azurerm_machine_learning_compute_instance"
        and not node.attributes.get("idle_time_before_shutdown")
    ):
        return [
            _make_finding(
                INF_FIN_003,
                node,
                "Azure ML compute instance omits idle_time_before_shutdown",
            )
        ]
    return []


def _eval_fin_004(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    rtype = node.resource_type
    if rtype == "k8s_job":
        if not (_is_gpu_workload_node(node) or is_ai_named(node.name)):
            return []
        spec = node.attributes.get("spec", {})
        deadline = _as_int(spec.get("activeDeadlineSeconds")) if isinstance(spec, dict) else None
        if deadline is None or deadline <= 0:
            return [
                _make_finding(
                    INF_FIN_004,
                    node,
                    "Kubernetes AI/GPU Job omits spec.activeDeadlineSeconds",
                )
            ]
    elif rtype == "aws_sagemaker_training_job":
        sc = unwrap_single_block(node.attributes.get("stopping_condition"))
        max_rt = _as_int(sc.get("max_runtime_in_seconds")) if isinstance(sc, dict) else None
        if max_rt is None or max_rt <= 0:
            return [
                _make_finding(
                    INF_FIN_004,
                    node,
                    "SageMaker training job omits stopping_condition.max_runtime_in_seconds",
                )
            ]
    elif rtype == "google_vertex_ai_custom_job":
        sched = unwrap_single_block(node.attributes.get("scheduling"))
        if not (isinstance(sched, dict) and sched.get("timeout")):
            return [
                _make_finding(
                    INF_FIN_004,
                    node,
                    "Vertex AI custom job omits scheduling.timeout",
                )
            ]
    return []


def register_finops_gpu_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_FIN_001, _eval_fin_001)
    registry.register_rule(INF_FIN_002, _eval_fin_002)
    registry.register_rule(INF_FIN_003, _eval_fin_003)
    registry.register_rule(INF_FIN_004, _eval_fin_004)
