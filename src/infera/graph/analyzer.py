"""Shared semantic predicates and graph analysis helpers for AI security rules."""

from __future__ import annotations

import re
from typing import Any

from infera.models.graph import EdgeType, InfrastructureGraph
from infera.models.resource import ResourceNode
from infera.parsers.hcl_normalizer import as_bool, as_str
from infera.parsers.iam_policy import extract_assume_role_principals, extract_iam_statements
from infera.parsers.tf_resolver import is_unresolved

_LLM_TOKENS = (
    "ollama",
    "vllm",
    "text-generation-inference",
    "huggingface/text-generation",
    "tgi",
    "litellm",
    "rayproject/ray",
    "ray-head",
    "ray-serve",
    "tritonserver",
    "triton-inference",
    "triton",
    "llama.cpp",
    "localai",
)

_VECTOR_DB_TOKENS = (
    "qdrant",
    "milvus",
    "weaviate",
    "chroma",
    "chromadb",
    "pgvector",
)

_AI_NAME_TOKENS = (
    "sagemaker",
    "bedrock",
    "vertex",
    "openai",
    "llm",
    "rag",
    "model",
    "models",
    "dataset",
    "datasets",
    "weights",
    "training",
    "embedding",
    "embeddings",
    "ai-",
    "-ai",
    "ml-",
    "-ml",
)

_SENSITIVE_SECRET_ENV_NAMES = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACE_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "PINECONE_API_KEY",
        "COHERE_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "MISTRAL_API_KEY",
        "GROQ_API_KEY",
        "REPLICATE_API_TOKEN",
    }
)

_HIGH_CONFIDENCE_KEY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/LLM key prefix (sk-)", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("Anthropic key prefix (sk-ant-)", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("HuggingFace token prefix (hf_)", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")),
    ("Google/Gemini API key (AIza)", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
]

_PLACEHOLDER_MARKERS = (
    "changeme",
    "replace_me",
    "placeholder",
    "your_",
    "your-",
    "<",
    ">",
    "example",
    "fake-for-",
    "for-tests",
    "for_tests",
    "dummy",
    "not-a-secret",
)

_LOCAL_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_BROAD_STORAGE_ACTIONS = frozenset(
    {
        "*",
        "*:*",
        "s3:*",
        "s3:getobject",
        "s3:listbucket",
        "s3:putobject",
        "s3:deleteobject",
    }
)

_BROAD_TOOL_ACTIONS = frozenset(
    {
        "*",
        "*:*",
        "lambda:invokefunction",
        "lambda:*",
        "s3:putobject",
        "s3:*",
        "iam:*",
        "bedrock:*",
    }
)

_WILDCARD_AI_ACTIONS = frozenset(
    {"*", "*:*", "s3:*", "bedrock:*", "iam:*", "sagemaker:*", "kms:*"}
)


def _node_images_and_names(node: ResourceNode) -> list[str]:
    tokens = [node.name.lower()]
    if node.resource_type == "docker_compose_service":
        img = str(node.attributes.get("image", "")).lower()
        if img:
            tokens.append(img)
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if isinstance(c, dict):
                tokens.append(str(c.get("image", "")).lower())
                tokens.append(str(c.get("name", "")).lower())
    return tokens


def _matches_any_token(values: list[str], tokens: tuple[str, ...]) -> bool:
    for val in values:
        for tok in tokens:
            if tok == "tgi" or tok == "ray":
                if re.search(rf"(^|[^a-z0-9]){re.escape(tok)}([^a-z0-9]|$)", val):
                    return True
            elif tok in val:
                return True
    return False


def is_llm_runtime(node: ResourceNode) -> bool:
    """Return True if a K8s or Docker Compose resource runs a self-hosted LLM runtime."""
    if node.resource_type not in {
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_daemonset",
        "k8s_service",
        "k8s_ingress",
    }:
        return False
    return _matches_any_token(_node_images_and_names(node), _LLM_TOKENS)


def is_vector_db(node: ResourceNode) -> bool:
    """Return True if a node represents a Vector Database service or OpenSearch Serverless."""
    if node.resource_type in {
        "aws_opensearchserverless_collection",
        "aws_opensearchserverless_security_policy",
    }:
        return True
    if node.resource_type not in {
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_service",
        "k8s_ingress",
    }:
        return False
    return _matches_any_token(_node_images_and_names(node), _VECTOR_DB_TOKENS)


def is_ai_named(name: str) -> bool:
    """Return True if a resource name strongly indicates AI/ML/RAG/model data."""
    lower = name.lower()
    return any(tok in lower for tok in _AI_NAME_TOKENS)


def get_env_map(node: ResourceNode) -> dict[str, str]:
    """Return flattened literal (non-secretKeyRef) environment variables for a workload."""
    env: dict[str, str] = {}
    if node.resource_type == "docker_compose_service":
        raw_env = node.attributes.get("environment", {})
        if isinstance(raw_env, dict):
            for k, v in raw_env.items():
                env[str(k)] = str(v)
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            c_env = c.get("env", {})
            if isinstance(c_env, dict):
                for k, entry in c_env.items():
                    if isinstance(entry, dict) and not entry.get("from_ref"):
                        val = entry.get("value")
                        if val is not None:
                            env[str(k)] = str(val)
    return env


def _is_env_var_reference(value: str) -> bool:
    stripped = value.strip()
    if stripped.startswith("$") and ("{" in stripped or re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", stripped)):
        return True
    return bool(stripped.startswith("data.") or stripped.startswith("var."))


def _is_placeholder(value: str) -> bool:
    lower = value.strip().lower()
    if not lower:
        return True
    return any(marker in lower for marker in _PLACEHOLDER_MARKERS)


def _check_secret_kv(key: str, value: str) -> str | None:
    if _is_env_var_reference(value) or _is_placeholder(value):
        return None
    upper_key = key.upper()
    if upper_key in _SENSITIVE_SECRET_ENV_NAMES and len(value.strip()) >= 8:
        return f"hardcoded secret in {key}"
    for label, pattern in _HIGH_CONFIDENCE_KEY_PATTERNS:
        if pattern.search(value):
            return f"{label} in {key}"
    return None


def find_hardcoded_secrets(node: ResourceNode) -> list[str]:
    """Inspect parsed env vars and attributes for hardcoded AI provider API keys."""
    findings: list[str] = []

    if node.resource_type in {
        "docker_compose_service",
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_daemonset",
    }:
        for key, value in get_env_map(node).items():
            reason = _check_secret_kv(key, value)
            if reason and reason not in findings:
                findings.append(reason)
        return findings

    if node.resource_type == "k8s_configmap":
        data = node.attributes.get("data", {})
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, str):
                    reason = _check_secret_kv(str(key), value)
                    if reason and reason not in findings:
                        findings.append(reason)
        return findings

    # Terraform resources: walk parsed attribute values.
    def _walk_tf(key_path: str, val: Any) -> None:
        if isinstance(val, str):
            leaf_key = key_path.rsplit(".", 1)[-1]
            reason = _check_secret_kv(leaf_key, val)
            if reason and reason not in findings:
                findings.append(reason)
        elif isinstance(val, dict):
            for k, v in val.items():
                _walk_tf(f"{key_path}.{k}" if key_path else str(k), v)
        elif isinstance(val, list):
            for item in val:
                _walk_tf(key_path, item)

    _walk_tf("", node.attributes)
    return findings


def is_docker_port_public(node: ResourceNode) -> tuple[bool, str]:
    """Return (True, evidence) if a Docker Compose service binds a port to 0.0.0.0 / all interfaces."""
    ports = node.attributes.get("ports", [])
    if not isinstance(ports, list):
        return (False, "")
    for port in ports:
        if not isinstance(port, dict):
            continue
        host_ip = str(port.get("host_ip") or "0.0.0.0").strip().lower()
        host_port = str(port.get("host_port") or "").strip()
        container_port = str(port.get("container_port") or "").strip()
        if host_ip not in _LOCAL_BIND_HOSTS and (host_port or container_port):
            return (True, f"port bound to {host_ip}:{host_port or container_port}")
    return (False, "")


def _is_bound_all_interfaces_in_args(node: ResourceNode) -> bool:
    tokens: list[str] = []
    if node.resource_type == "docker_compose_service":
        tokens.extend(str(a) for a in node.attributes.get("command", []))
        env = get_env_map(node)
        tokens.extend(f"{k}={v}" for k, v in env.items())
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if isinstance(c, dict):
                tokens.extend(str(a) for a in c.get("command", []))
                tokens.extend(str(a) for a in c.get("args", []))
        for k, v in get_env_map(node).items():
            tokens.append(f"{k}={v}")
    joined = " ".join(tokens)
    return "0.0.0.0" in joined


def _k8s_ingress_missing_tls_or_auth(ing: ResourceNode) -> tuple[bool, str]:
    spec = ing.attributes.get("spec", {})
    tls = spec.get("tls") if isinstance(spec, dict) else None
    has_tls = isinstance(tls, list) and len(tls) > 0
    annotations = ing.metadata.get("annotations", {})
    auth_keys = (
        "auth-url",
        "auth-type",
        "auth-signin",
        "basic-auth",
        "oauth",
        "jwt",
        "oidc",
    )
    has_auth = isinstance(annotations, dict) and any(
        any(tok in str(k).lower() for tok in auth_keys)
        for k in annotations
    )
    reasons: list[str] = []
    if not has_tls:
        reasons.append("missing TLS")
    if not has_auth:
        reasons.append("missing auth annotation")
    return (bool(reasons), ", ".join(reasons))


def is_publicly_exposed_workload(
    node: ResourceNode,
    graph: InfrastructureGraph,
) -> tuple[bool, str]:
    """Check if a Docker Compose or K8s node is publicly exposed."""
    if node.resource_type == "docker_compose_service":
        return is_docker_port_public(node)

    if node.resource_type == "k8s_service":
        spec = node.attributes.get("spec", {})
        svc_type = str(spec.get("type", "ClusterIP")) if isinstance(spec, dict) else "ClusterIP"
        if svc_type in {"LoadBalancer", "NodePort"}:
            return (True, f"Service type is {svc_type}")
        # Also check if an Ingress exposes this Service without TLS/auth.
        for edge in graph.incoming(node.id, {EdgeType.EXPOSES_WORKLOAD}):
            src = graph.nodes.get(edge.source_id)
            if src is not None and src.resource_type == "k8s_ingress":
                exposed, reason = _k8s_ingress_missing_tls_or_auth(src)
                if exposed:
                    return (True, f"exposed by {src.address} ({reason})")
        return (False, "")

    if node.resource_type == "k8s_ingress":
        exposed, reason = _k8s_ingress_missing_tls_or_auth(node)
        return (exposed, f"Ingress {reason}" if exposed else "")

    if node.resource_type in {
        "k8s_deployment",
        "k8s_pod",
        "k8s_statefulset",
        "k8s_daemonset",
    }:
        for edge in graph.incoming(node.id, {EdgeType.EXPOSES_WORKLOAD}):
            src = graph.nodes.get(edge.source_id)
            if src is not None:
                exposed, reason = is_publicly_exposed_workload(src, graph)
                if exposed:
                    return (True, f"exposed via {src.address}: {reason}")
        if _is_bound_all_interfaces_in_args(node) and bool(node.metadata.get("host_network")):
            return (True, "bound to 0.0.0.0 with hostNetwork: true")
        return (False, "")

    return (False, "")


def _all_env_keys(node: ResourceNode) -> dict[str, str]:
    """Return all env var names including secretKeyRef ones (value '<ref>' when referenced)."""
    env: dict[str, str] = {}
    if node.resource_type == "docker_compose_service":
        raw_env = node.attributes.get("environment", {})
        if isinstance(raw_env, dict):
            for k, v in raw_env.items():
                env[str(k)] = str(v)
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            c_env = c.get("env", {})
            if isinstance(c_env, dict):
                for k, entry in c_env.items():
                    if isinstance(entry, dict):
                        if entry.get("from_ref"):
                            env[str(k)] = "<secretKeyRef>"
                        elif entry.get("value") is not None:
                            env[str(k)] = str(entry.get("value"))
    return env


def is_vector_db_unauthenticated(node: ResourceNode) -> tuple[bool, str]:
    """Detect disabled or missing authentication on Vector DB workloads."""
    tokens = _node_images_and_names(node)
    env = _all_env_keys(node)
    env_upper = {k.upper(): v for k, v in env.items()}

    if any("weaviate" in t for t in tokens):
        anon = as_bool(env_upper.get("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED"))
        apikey_enabled = as_bool(env_upper.get("AUTHENTICATION_APIKEY_ENABLED"))
        if anon is True:
            return (True, "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true")
        if apikey_enabled is not True and not env_upper.get("AUTHENTICATION_APIKEY_ALLOWED_KEYS"):
            return (True, "Weaviate API key authentication not configured")
        return (False, "")

    if any("qdrant" in t for t in tokens):
        if not env_upper.get("QDRANT__SERVICE__API_KEY") and not env_upper.get(
            "QDRANT__SERVICE__READ_ONLY_API_KEY"
        ):
            return (True, "QDRANT__SERVICE__API_KEY is missing")
        return (False, "")

    if any("chroma" in t for t in tokens):
        if not env_upper.get("CHROMA_SERVER_AUTH_CREDENTIALS") and not env_upper.get(
            "CHROMA_SERVER_AUTHN_CREDENTIALS"
        ):
            return (True, "CHROMA_SERVER_AUTH_CREDENTIALS is missing")
        return (False, "")

    if any("milvus" in t for t in tokens):
        auth_enabled = as_bool(env_upper.get("COMMON_SECURITY_AUTHORIZATIONENABLED"))
        if auth_enabled is not True:
            return (True, "Milvus authorization not enabled (COMMON_SECURITY_AUTHORIZATIONENABLED!=true)")
        return (False, "")

    if any("pgvector" in t for t in tokens):
        trust = env_upper.get("POSTGRES_HOST_AUTH_METHOD", "").lower()
        if trust == "trust":
            return (True, "POSTGRES_HOST_AUTH_METHOD=trust")
        return (False, "")

    return (False, "")


def is_vector_db_without_tls(node: ResourceNode) -> tuple[bool, str]:
    """Detect missing or disabled TLS on Vector DB workloads."""
    tokens = _node_images_and_names(node)
    env = _all_env_keys(node)
    env_upper = {k.upper(): v for k, v in env.items()}

    if any("qdrant" in t for t in tokens):
        tls_enabled = as_bool(env_upper.get("QDRANT__SERVICE__ENABLE_TLS"))
        if tls_enabled is not True:
            return (True, "QDRANT__SERVICE__ENABLE_TLS is false or omitted")
        return (False, "")

    if any("milvus" in t for t in tokens):
        tls_mode = env_upper.get("COMMON_SECURITY_TLSMODE", "0").strip()
        if tls_mode in {"", "0", "false"}:
            return (True, "Milvus TLS disabled (COMMON_SECURITY_TLSMODE is 0 or omitted)")
        return (False, "")

    if any("weaviate" in t for t in tokens):
        has_cert = bool(env_upper.get("TLS_CERTIFICATE") or env_upper.get("HTTPS_CERT_FILE"))
        if not has_cert:
            return (True, "Weaviate TLS certificate not configured")
        return (False, "")

    if any("chroma" in t for t in tokens):
        has_tls = bool(env_upper.get("CHROMA_SSL_CERTFILE") or env_upper.get("CHROMA_TLS_ENABLED"))
        if as_bool(env_upper.get("CHROMA_TLS_ENABLED")) is True or has_tls:
            return (False, "")
        return (True, "Chroma TLS not enabled")

    if any("pgvector" in t for t in tokens):
        cmd_str = " ".join(str(x) for x in node.attributes.get("command", []))
        ssl_on = as_bool(env_upper.get("POSTGRES_SSL")) is True or "ssl=on" in cmd_str.lower()
        if not ssl_on:
            return (True, "pgvector TLS (ssl=on) not enabled")
        return (False, "")

    return (False, "")


def is_ai_iam_role(role_node: ResourceNode, graph: InfrastructureGraph) -> bool:
    """Return True if an IAM role is associated with SageMaker, Bedrock, or AI workloads."""
    if role_node.resource_type != "aws_iam_role":
        return False
    principals = extract_assume_role_principals(role_node, graph)
    if any("sagemaker" in p or "bedrock" in p for p in principals):
        return True
    for edge in graph.incoming(role_node.id, {EdgeType.ASSUMES_ROLE}):
        src = graph.nodes.get(edge.source_id)
        if src is not None and src.resource_type.startswith(("aws_sagemaker_", "aws_bedrock")):
            return True
    role_name = (as_str(role_node.attributes.get("name")) or role_node.name).lower()
    return any(tok in role_name for tok in ("sagemaker", "bedrock", "llm", "rag", "ml-", "-ml", "ai-"))


def is_ai_iam_policy(policy_node: ResourceNode, graph: InfrastructureGraph) -> bool:
    """Return True if an IAM policy node is attached to or named for AI workloads."""
    if policy_node.resource_type == "iam_policy_document":
        name_lower = policy_node.name.lower()
        if any(tok in name_lower for tok in ("sagemaker", "bedrock", "llm", "rag", "ai", "ml")):
            return True
        stmts = extract_iam_statements(policy_node, graph)
        return any(
            any("bedrock" in str(a).lower() or "sagemaker" in str(a).lower() for a in s.get("Action", []))
            for s in stmts
        )

    for edge in graph.incoming(policy_node.id, {EdgeType.ATTACHES_POLICY}):
        role = graph.nodes.get(edge.source_id)
        if role is not None and is_ai_iam_role(role, graph):
            return True

    # Direct reference to an aws_iam_role on inline role policy.
    if policy_node.resource_type == "aws_iam_role_policy":
        scope = str(policy_node.metadata.get("scope", "."))
        for ref in policy_node.references:
            if ref.startswith("aws_iam_role."):
                role = graph.get_by_address(ref, scope=scope)
                if role is not None and is_ai_iam_role(role, graph):
                    return True

    pname = (as_str(policy_node.attributes.get("name")) or policy_node.name).lower()
    return any(tok in pname for tok in ("sagemaker", "bedrock", "llm", "rag", "ml-", "-ml", "ai-"))


def find_wildcard_ai_statements(
    policy_node: ResourceNode,
    graph: InfrastructureGraph,
) -> list[str]:
    """Return evidence strings for Allow statements granting wildcard actions on Resource '*'."""
    hits: list[str] = []
    for stmt in extract_iam_statements(policy_node, graph):
        if stmt.get("Effect", "Allow").lower() != "allow":
            continue
        resources = [str(r).strip() for r in stmt.get("Resource", [])]
        if "*" not in resources:
            continue
        actions = [str(a).strip() for a in stmt.get("Action", [])]
        bad_actions = [a for a in actions if a.lower() in _WILDCARD_AI_ACTIONS]
        if bad_actions:
            hits.append(f"Action={bad_actions} on Resource=['*']")
    return hits


def role_has_broad_storage_access(
    role_node: ResourceNode,
    graph: InfrastructureGraph,
) -> tuple[bool, list[ResourceNode], str]:
    """Check if an AWS IAM role has broad S3/wildcard permissions and return linked policies."""
    matched_policies: list[ResourceNode] = []
    evidence = ""
    for edge in graph.outgoing(role_node.id, {EdgeType.ATTACHES_POLICY}):
        pol = graph.nodes.get(edge.target_id)
        if pol is None:
            continue
        for stmt in extract_iam_statements(pol, graph):
            if stmt.get("Effect", "Allow").lower() != "allow":
                continue
            actions = [str(a).lower() for a in stmt.get("Action", [])]
            resources = [str(r) for r in stmt.get("Resource", [])]
            has_broad_action = any(a in _BROAD_STORAGE_ACTIONS for a in actions)
            has_broad_resource = any(
                r == "*" or r.startswith("arn:aws:s3:::*") or "s3:::" in r
                for r in resources
            )
            if has_broad_action and has_broad_resource:
                matched_policies.append(pol)
                evidence = f"{pol.address} grants {stmt.get('Action')} on {stmt.get('Resource')}"
                break
    return (bool(matched_policies), matched_policies, evidence)


def role_has_broad_tool_execution(
    role_node: ResourceNode,
    graph: InfrastructureGraph,
) -> tuple[bool, ResourceNode | None, str]:
    """Check if an AWS IAM role allows broad tool mutation (Lambda invoke, S3 write, wildcard)."""
    for edge in graph.outgoing(role_node.id, {EdgeType.ATTACHES_POLICY}):
        pol = graph.nodes.get(edge.target_id)
        if pol is None:
            continue
        for stmt in extract_iam_statements(pol, graph):
            if stmt.get("Effect", "Allow").lower() != "allow":
                continue
            actions = [str(a).lower() for a in stmt.get("Action", [])]
            bad = [a for a in actions if a in _BROAD_TOOL_ACTIONS]
            if bad:
                return (
                    True,
                    pol,
                    f"{pol.address} grants {bad} on {stmt.get('Resource')}",
                )
    return (False, None, "")


def is_sagemaker_notebook_public(node: ResourceNode) -> bool:
    raw = node.attributes.get("direct_internet_access")
    if is_unresolved(raw):
        return False
    val = as_str(raw)
    return val is None or val.lower() == "enabled"


def is_gcp_notebook_public(node: ResourceNode) -> bool:
    gce = node.attributes.get("gce_setup")
    val: Any = node.attributes.get("disable_public_ip")
    if val is None and isinstance(gce, dict):
        val = gce.get("disable_public_ip")
    if is_unresolved(val):
        return False
    # In GCP notebooks/workbench, omitting disable_public_ip defaults to public IP enabled.
    return as_bool(val, default=False) is not True
