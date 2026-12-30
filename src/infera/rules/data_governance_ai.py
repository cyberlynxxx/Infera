"""MLOps experiment store, PII ingestion, and LLM moderation rules (INF-DAT-001 .. INF-DAT-003)."""

from __future__ import annotations

from infera.graph.analyzer import get_env_map, is_llm_runtime, is_publicly_exposed_workload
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

_EXPERIMENT_SERVERS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("mlflow", ("5000",), "MLflow"),
    ("minio", ("9000", "9001"), "MinIO"),
    ("clearml", ("8008", "8080"), "ClearML"),
    ("wandb", ("8080",), "Weights & Biases"),
)

_GUARDRAIL_MARKERS = (
    "guardrail",
    "moderation",
    "llamaguard",
    "nemo_guardrails",
    "content_filter",
    "safety_filter",
    "lakera",
)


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


def detect_experiment_server_risk(node: ResourceNode, graph: InfrastructureGraph) -> tuple[bool, str]:
    """Return (True, evidence) if node exposes MLflow/MinIO/ClearML/W&B without auth or TLS."""
    if node.resource_type not in {"docker_compose_service", "k8s_deployment", "k8s_statefulset", "k8s_pod"}:
        return (False, "")

    haystack_parts = [node.name.lower()]
    if node.resource_type == "docker_compose_service":
        haystack_parts.append(str(node.attributes.get("image", "")).lower())
        haystack_parts.append(" ".join(str(x) for x in node.attributes.get("command", [])).lower())
    else:
        for c in node.metadata.get("containers", []):
            if isinstance(c, dict):
                haystack_parts.append(str(c.get("image", "")).lower())
                haystack_parts.append(str(c.get("name", "")).lower())
                haystack_parts.append(" ".join(str(x) for x in c.get("args", [])).lower())
    hay = " ".join(haystack_parts)

    matched_label = ""
    for token, _ports, label in _EXPERIMENT_SERVERS:
        if token in hay:
            matched_label = label
            break
    if not matched_label:
        return (False, "")

    exposed, exp_ev = is_publicly_exposed_workload(node, graph)
    if not exposed and "0.0.0.0" not in hay:
        return (False, "")

    env = {k.upper(): str(v) for k, v in get_env_map(node).items()}
    env_all = str(node.attributes).upper()
    has_auth = False
    if matched_label == "MLflow":
        has_auth = (
            "BASIC-AUTH" in hay.upper()
            or "MLFLOW_TRACKING_USERNAME" in env_all
            or "MLFLOW_AUTH" in env_all
        )
    elif matched_label == "MinIO":
        has_auth = (
            ("MINIO_ROOT_PASSWORD" in env_all and env.get("MINIO_ROOT_PASSWORD") not in {"minioadmin", ""})
            and "MINIO_CERT" in env_all
        )
    elif matched_label == "ClearML":
        has_auth = "CLEARML_AUTH" in env_all or "API_AUTH" in env_all
    elif matched_label == "Weights & Biases":
        has_auth = "WANDB_AUTH" in env_all or "OIDC" in env_all

    if has_auth:
        return (False, "")
    return (True, f"{matched_label} experiment/artifact store exposed without auth/TLS ({exp_ev or '0.0.0.0'})")


INF_DAT_001 = RuleMetadata(
    rule_id="INF-DAT-001",
    title="Unredacted PII Fields Flow Into LLM Training or RAG Ingestion",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["data_pipeline"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0024"]),
    description=(
        "A RAG embedding, vector database upsert, or model fine-tuning pipeline references "
        "sensitive PII fields (`ssn`, `email`, `phone`, `credit_card`, `dob`, `medical_record`, "
        "`patient_id`) without redaction or anonymization middleware."
    ),
    remediation=RemediationPatch(
        steps=[
            "Scrub PII using Presidio, scrubadub, or an explicit anonymization stage prior to embedding or fine-tuning.",
        ],
        patch_snippet="from presidio_analyzer import AnalyzerEngine\n# Redact PII before vector upsert",
    ),
)

INF_DAT_002 = RuleMetadata(
    rule_id="INF-DAT-002",
    title="ML Experiment Tracking or Artifact Store Exposed Without Auth/TLS",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["docker_compose_service", "k8s_deployment", "k8s_statefulset", "k8s_pod"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "An MLflow, MinIO, ClearML, or self-hosted Weights & Biases server is exposed on a public "
        "interface (`0.0.0.0`, `LoadBalancer`, or `NodePort`) without authentication and TLS, "
        "enabling model artifact or dataset poisoning."
    ),
    remediation=RemediationPatch(
        steps=[
            "Bind experiment stores to private networks, require authentication (`--app-name basic-auth` / strong secret creds), and enforce TLS.",
        ],
        patch_snippet='command: ["mlflow", "server", "--host", "127.0.0.1", "--app-name", "basic-auth"]',
    ),
)

INF_DAT_003 = RuleMetadata(
    rule_id="INF-DAT-003",
    title="Public LLM Gateway or Endpoint Missing Output Guardrail/Moderation",
    severity=Severity.MEDIUM,
    provider=CloudProvider.MULTI,
    target_types=["agentic_gateway", "docker_compose_service", "k8s_deployment"],
    compliance=ComplianceMapping(owasp_llm=["LLM05"], mitre_atlas=["AML.T0051"]),
    description=(
        "A user-facing AI gateway or publicly exposed LLM inference endpoint omits output "
        "moderation, guardrail configuration, or content-filter policy."
    ),
    remediation=RemediationPatch(
        steps=[
            "Attach a guardrail or content-moderation layer (Bedrock Guardrails, LlamaGuard, NeMo Guardrails, or gateway content_filter).",
        ],
        patch_snippet="guardrails:\n  - name: content_filter\n    mode: post_call",
    ),
)


def _eval_dat_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    fields = node.attributes.get("pii_fields", [])
    if not fields or node.attributes.get("has_redaction", False):
        return []
    return [
        _make_finding(
            INF_DAT_001,
            node,
            f"PII field(s) {fields} ingested into LLM/RAG pipeline without redaction middleware",
        )
    ]


def _eval_dat_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hit, ev = detect_experiment_server_risk(node, graph)
    if not hit:
        return []
    return [_make_finding(INF_DAT_002, node, ev)]


def _eval_dat_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    raw_low = f"{node.attributes} {node.metadata}".lower()
    if any(m in raw_low for m in _GUARDRAIL_MARKERS):
        return []
    if node.resource_type == "agentic_gateway":
        return [
            _make_finding(
                INF_DAT_003,
                node,
                "AI gateway omits guardrail/moderation/content_filter configuration",
            )
        ]
    if is_llm_runtime(node):
        exposed, exp_ev = is_publicly_exposed_workload(node, graph)
        if exposed:
            return [
                _make_finding(
                    INF_DAT_003,
                    node,
                    f"public LLM endpoint ({exp_ev}) lacks guardrail/moderation configuration",
                )
            ]
    return []


def register_data_governance_ai_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_DAT_001, _eval_dat_001)
    registry.register_rule(INF_DAT_002, _eval_dat_002)
    registry.register_rule(INF_DAT_003, _eval_dat_003)
