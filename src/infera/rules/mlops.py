"""MLOps, model supply-chain, and GPU workload security rules (INF-MLO-001 .. INF-MLO-004)."""

from __future__ import annotations

import re

from infera.graph.analyzer import (
    get_env_map,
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
from infera.parsers.hcl_normalizer import as_bool
from infera.rules.registry import RuleRegistry

_ML_IMAGE_TOKENS = (
    "vllm",
    "ollama",
    "text-generation-inference",
    "tgi",
    "triton",
    "rayproject/ray",
    "ray-head",
    "ray-serve",
    "litellm",
    "mlflow",
    "jupyter",
    "gradio",
    "comfyui",
)

_MLOPS_PORTS: dict[int, str] = {
    8265: "Ray Dashboard",
    5000: "MLflow Tracking UI",
    8888: "Jupyter Notebook",
    7860: "Gradio UI",
    8188: "ComfyUI",
}

_MLOPS_NAME_TOKENS = (
    "ray",
    "mlflow",
    "jupyter",
    "gradio",
    "comfyui",
)

_UNSAFE_DESER_ENV_KEYS = (
    "TRUST_REMOTE_CODE",
    "ALLOW_PICKLE",
    "HF_TRUST_REMOTE_CODE",
    "TRANSFORMERS_TRUST_REMOTE_CODE",
)

_AUTH_ENV_KEYS = (
    "MLFLOW_TRACKING_USERNAME",
    "MLFLOW_TRACKING_PASSWORD",
    "JUPYTER_TOKEN",
    "JUPYTER_PASSWORD",
    "GRADIO_AUTH",
    "RAY_AUTH",
    "API_KEY",
    "AUTH_TOKEN",
    "BASIC_AUTH",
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


INF_MLO_001 = RuleMetadata(
    rule_id="INF-MLO-001",
    title="Unpinned AI/LLM Model Revision or Mutable Container Image Tag",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_daemonset",
        "aws_sagemaker_model",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "An LLM/ML inference workload uses a mutable container tag (`:latest` or untagged) "
        "or loads a HuggingFace model without pinning an immutable commit revision "
        "(`--revision <sha>` / `HF_REVISION=<sha>`), exposing production serving to model "
        "or supply-chain tampering."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin container images to an explicit semantic version or SHA256 digest instead of `:latest`.",
            "Pin model revisions to an immutable 40-character HuggingFace commit SHA via `--revision` or `HF_REVISION`.",
        ],
        patch_snippet=(
            "image: vllm/vllm-openai:v0.5.4@sha256:0123456789abcdef...\n"
            "args:\n"
            '  - "--model"\n'
            '  - "meta-llama/Meta-Llama-3-8B"\n'
            '  - "--revision"\n'
            '  - "8f3c2d1a0b9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c"'
        ),
    ),
)

INF_MLO_002 = RuleMetadata(
    rule_id="INF-MLO-002",
    title="Unsafe Model Deserialization Enabled (trust_remote_code / Pickle)",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_daemonset",
        "aws_sagemaker_model",
        "aws_sagemaker_endpoint_configuration",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "The workload enables arbitrary code execution during model loading via "
        "`--trust-remote-code`, `trust_remote_code=true`, or `ALLOW_PICKLE=true`, "
        "turning a compromised model artifact into remote code execution."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove `--trust-remote-code` and set `TRUST_REMOTE_CODE=false`.",
            "Use `safetensors` format instead of pickle-based `.pt`/`.bin` checkpoints and set `ALLOW_PICKLE=false`.",
        ],
        patch_snippet=(
            "env:\n"
            "  - name: TRUST_REMOTE_CODE\n"
            '    value: "false"\n'
            "  - name: ALLOW_PICKLE\n"
            '    value: "false"'
        ),
    ),
)

INF_MLO_003 = RuleMetadata(
    rule_id="INF-MLO-003",
    title="Unauthenticated MLOps Control Plane Publicly Exposed",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=[
        "docker_compose_service",
        "k8s_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "An MLOps dashboard or interactive control plane (Ray Dashboard 8265, MLflow 5000, "
        "Jupyter 8888, Gradio 7860, or ComfyUI 8188) is exposed publicly (`0.0.0.0`, "
        "`LoadBalancer`, or `NodePort`) without authentication controls."
    ),
    remediation=RemediationPatch(
        steps=[
            "Bind control plane ports to `127.0.0.1` or `ClusterIP` and access via VPN/IAP/port-forwarding.",
            "Enable built-in authentication (e.g., `JUPYTER_TOKEN`, `MLFLOW_TRACKING_USERNAME`, `GRADIO_AUTH`, or OAuth2 proxy annotations).",
        ],
        patch_snippet=(
            "ports:\n"
            '  - "127.0.0.1:8265:8265"\n'
            "environment:\n"
            "  MLFLOW_TRACKING_USERNAME: ${MLFLOW_USER}\n"
            "  MLFLOW_TRACKING_PASSWORD: ${MLFLOW_PASS}"
        ),
    ),
)

INF_MLO_004 = RuleMetadata(
    rule_id="INF-MLO-004",
    title="GPU or LLM Inference Workload Missing Resource Limits",
    severity=Severity.MEDIUM,
    provider=CloudProvider.KUBERNETES,
    target_types=[
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM10"], mitre_atlas=["AML.T0029"]),
    description=(
        "A Kubernetes GPU or LLM inference workload omits `resources.limits.memory` or "
        "`resources.limits[\"nvidia.com/gpu\"]`, risking node exhaustion and Denial-of-Wallet "
        "resource contention."
    ),
    remediation=RemediationPatch(
        steps=[
            "Declare explicit `resources.limits.memory` and `resources.limits[\"nvidia.com/gpu\"]` on inference containers.",
        ],
        patch_snippet=(
            "resources:\n"
            "  limits:\n"
            "    memory: \"32Gi\"\n"
            '    nvidia.com/gpu: "1"'
        ),
    ),
)


def _is_ml_image(image: str) -> bool:
    lower = image.lower()
    return any(tok in lower for tok in _ML_IMAGE_TOKENS)


def _image_is_mutable(image: str) -> bool:
    cleaned = image.strip()
    if not cleaned or "@sha256:" in cleaned:
        return False
    # Split off registry port if present by checking last path segment.
    last_seg = cleaned.rsplit("/", 1)[-1]
    if ":" not in last_seg:
        return True
    tag = last_seg.rsplit(":", 1)[1].lower()
    return tag in {"latest", "main", "master", "nightly", "edge", "dev"}


def _tokens_and_env(node: ResourceNode) -> tuple[list[str], list[str], dict[str, str]]:
    images: list[str] = []
    args: list[str] = []
    env = get_env_map(node)
    if node.resource_type == "docker_compose_service":
        img = str(node.attributes.get("image", ""))
        if img:
            images.append(img)
        cmd = node.attributes.get("command", [])
        if isinstance(cmd, list):
            args.extend(str(a) for a in cmd)
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            img = str(c.get("image", ""))
            if img:
                images.append(img)
            args.extend(str(a) for a in c.get("command", []))
            args.extend(str(a) for a in c.get("args", []))
    return (images, args, env)


def _is_pinned_sha(val: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}", val.strip()))


def has_unpinned_model_or_image(node: ResourceNode) -> tuple[bool, str]:
    """Shared predicate detecting mutable ML tags or unpinned model revisions."""
    images, args, env = _tokens_and_env(node)
    issues: list[str] = []

    for img in images:
        if _is_ml_image(img) and _image_is_mutable(img):
            issues.append(f"mutable image tag '{img}'")

    args_joined = " ".join(args)
    env_upper = {k.upper(): v for k, v in env.items()}

    # Check explicit HF revision env or CLI flag.
    rev_env = env_upper.get("HF_REVISION") or env_upper.get("MODEL_REVISION")
    if rev_env is not None and not _is_pinned_sha(rev_env):
        issues.append(f"unpinned model revision env ({rev_env!r})")

    rev_match = re.search(r"--revision(?:=|\s+)([^\s]+)", args_joined)
    if rev_match is not None:
        rev_val = rev_match.group(1).strip('"').strip("'")
        if not _is_pinned_sha(rev_val):
            issues.append(f"unpinned --revision '{rev_val}'")
    elif (
        ("--model" in args_joined or "--model-id" in args_joined)
        and rev_env is None
        and (any(_is_ml_image(i) for i in images) or is_llm_runtime(node))
    ):
        issues.append("model specified without pinned --revision <40-char SHA>")

    if node.resource_type == "aws_sagemaker_model":
        pc = node.attributes.get("primary_container")
        if isinstance(pc, dict):
            img = str(pc.get("image", ""))
            if img and _image_is_mutable(img):
                issues.append(f"mutable SageMaker model image '{img}'")
            pc_env = pc.get("environment")
            if isinstance(pc_env, dict):
                hf_rev = str(pc_env.get("HF_REVISION", "")).strip()
                if pc_env.get("HF_MODEL_ID") and (not hf_rev or not _is_pinned_sha(hf_rev)):
                    issues.append("HF_MODEL_ID specified without pinned HF_REVISION SHA")

    return (bool(issues), "; ".join(issues))


def has_unsafe_deserialization(node: ResourceNode) -> tuple[bool, str]:
    """Shared predicate detecting trust_remote_code or pickle deserialization."""
    _images, args, env = _tokens_and_env(node)
    issues: list[str] = []

    args_lower = " ".join(args).lower()
    if "--trust-remote-code" in args_lower or "trust_remote_code=true" in args_lower:
        issues.append("trust_remote_code enabled in container command/args")

    env_upper = {k.upper(): v for k, v in env.items()}
    for key in _UNSAFE_DESER_ENV_KEYS:
        if key in env_upper and as_bool(env_upper[key], default=False) is True:
            issues.append(f"{key}={env_upper[key]}")

    # Check Terraform SageMaker model / endpoint config attributes.
    if node.resource_type.startswith("aws_sagemaker_"):
        text_repr = str(node.attributes).lower()
        if "trust_remote_code" in text_repr and (
            "'true'" in text_repr or '"true"' in text_repr or ": true" in text_repr
        ):
            issues.append("trust_remote_code enabled in SageMaker configuration")
        if "allow_pickle" in text_repr and (
            "'true'" in text_repr or '"true"' in text_repr or ": true" in text_repr
        ):
            issues.append("allow_pickle enabled in SageMaker configuration")

    return (bool(issues), "; ".join(issues))


def _eval_mlo_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hit, ev = has_unpinned_model_or_image(node)
    return [_make_finding(INF_MLO_001, node, ev)] if hit else []


def _eval_mlo_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hit, ev = has_unsafe_deserialization(node)
    return [_make_finding(INF_MLO_002, node, ev)] if hit else []


def _node_exposed_mlops_ports(node: ResourceNode) -> list[str]:
    hits: list[str] = []
    if node.resource_type == "docker_compose_service":
        ports = node.attributes.get("ports", [])
        if isinstance(ports, list):
            for p in ports:
                if not isinstance(p, dict):
                    continue
                for key in ("container_port", "host_port"):
                    raw_p = str(p.get(key) or "")
                    if raw_p.isdigit() and int(raw_p) in _MLOPS_PORTS:
                        label = f"{_MLOPS_PORTS[int(raw_p)]} (:{raw_p})"
                        if label not in hits:
                            hits.append(label)
    elif node.resource_type == "k8s_service":
        spec = node.attributes.get("spec", {})
        if isinstance(spec, dict):
            for p in spec.get("ports", []) if isinstance(spec.get("ports"), list) else []:
                if isinstance(p, dict):
                    for key in ("port", "targetPort"):
                        val = p.get(key)
                        if isinstance(val, int) and val in _MLOPS_PORTS:
                            label = f"{_MLOPS_PORTS[val]} (:{val})"
                            if label not in hits:
                                hits.append(label)
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            for val in c.get("ports", []):
                if isinstance(val, int) and val in _MLOPS_PORTS:
                    label = f"{_MLOPS_PORTS[val]} (:{val})"
                    if label not in hits:
                        hits.append(label)
    return hits


def _has_mlops_auth(node: ResourceNode, graph: InfrastructureGraph) -> bool:
    env = get_env_map(node)
    env_upper = {k.upper(): v for k, v in env.items()}
    if any(
        any(tok in k for tok in _AUTH_ENV_KEYS) and bool(str(v).strip())
        for k, v in env_upper.items()
    ):
        return True
    # Check secretKeyRef auth env vars in K8s.
    if node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            for k in c.get("env", {}):
                if any(tok in str(k).upper() for tok in _AUTH_ENV_KEYS):
                    return True
        annotations = node.metadata.get("annotations", {})
        if isinstance(annotations, dict) and any(
            "auth" in str(k).lower() for k in annotations
        ):
            return True
        for edge in graph.incoming(node.id, {EdgeType.EXPOSES_WORKLOAD}):
            src = graph.nodes.get(edge.source_id)
            if src is not None:
                s_ann = src.metadata.get("annotations", {})
                if isinstance(s_ann, dict) and any("auth" in str(k).lower() for k in s_ann):
                    return True
    return False


def _eval_mlo_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    mlops_ports = _node_exposed_mlops_ports(node)
    name_img_lower = " ".join(
        [node.name.lower(), str(node.attributes.get("image", "")).lower()]
    )
    if not mlops_ports and not any(tok in name_img_lower for tok in _MLOPS_NAME_TOKENS):
        return []
    exposed, exp_ev = is_publicly_exposed_workload(node, graph)
    if not exposed:
        return []
    if _has_mlops_auth(node, graph):
        return []
    desc = ", ".join(mlops_ports) if mlops_ports else "MLOps control plane"
    return [
        _make_finding(
            INF_MLO_003,
            node,
            f"{desc} publicly exposed without authentication ({exp_ev})",
        )
    ]


def _eval_mlo_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    containers = node.metadata.get("containers", [])
    if not isinstance(containers, list):
        return []
    is_gpu_or_llm = is_llm_runtime(node)
    issues: list[str] = []

    for c in containers:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name", "container"))
        res = c.get("resources", {})
        limits = res.get("limits", {}) if isinstance(res, dict) and isinstance(res.get("limits"), dict) else {}
        requests = res.get("requests", {}) if isinstance(res, dict) and isinstance(res.get("requests"), dict) else {}
        uses_gpu = bool(
            "nvidia.com/gpu" in requests
            or "nvidia.com/gpu" in limits
            or "amd.com/gpu" in requests
            or "amd.com/gpu" in limits
        )
        if not (is_gpu_or_llm or uses_gpu):
            continue
        missing: list[str] = []
        if "memory" not in limits:
            missing.append("resources.limits.memory")
        if "nvidia.com/gpu" not in limits and "amd.com/gpu" not in limits:
            missing.append('resources.limits["nvidia.com/gpu"]')
        if missing:
            issues.append(f"container '{cname}' missing {', '.join(missing)}")

    if issues:
        return [_make_finding(INF_MLO_004, node, "; ".join(issues))]
    return []


def register_mlops_rules(registry: RuleRegistry) -> None:
    """Register all MLOps & GPU workload rules (INF-MLO-001 .. INF-MLO-004)."""
    registry.register_rule(INF_MLO_001, _eval_mlo_001)
    registry.register_rule(INF_MLO_002, _eval_mlo_002)
    registry.register_rule(INF_MLO_003, _eval_mlo_003)
    registry.register_rule(INF_MLO_004, _eval_mlo_004)
