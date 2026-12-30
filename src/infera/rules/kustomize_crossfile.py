"""Kustomize overlay & cross-file taint/secret rules (INF-KST-001..003, INF-XFL-001..002)."""

from __future__ import annotations

from infera.models.finding import (
    ComplianceMapping,
    Confidence,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.rules.registry import RuleRegistry

INF_KST_001 = RuleMetadata(
    rule_id="INF-KST-001",
    title="Kustomize Overlay Patch Weakens Base Workload Security",
    severity=Severity.HIGH,
    provider=CloudProvider.KUBERNETES,
    target_types=["kustomize_overlay"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A Kustomize overlay patch introduces a security regression relative to its base manifest "
        "(enabling `privileged: true`, `runAsUser: 0`, `hostNetwork: true`, disabling "
        "`readOnlyRootFilesystem`, or stripping `resources.limits`)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove privileged/root/hostNetwork overrides from production Kustomize patches and retain `resources.limits`.",
        ],
        patch_snippet="securityContext:\n  privileged: false\n  runAsNonRoot: true\n  readOnlyRootFilesystem: true",
    ),
)

INF_KST_002 = RuleMetadata(
    rule_id="INF-KST-002",
    title="Kustomize secretGenerator Embeds Plaintext AI/Cloud Credentials",
    severity=Severity.CRITICAL,
    provider=CloudProvider.KUBERNETES,
    target_types=["kustomize_overlay"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Kustomize `secretGenerator` embeds literal plaintext secrets or references a committed "
        "`.env` file containing non-placeholder AI/cloud credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace committed `secretGenerator` literals/env files with External Secrets Operator, Sealed Secrets, or KMS-backed injection.",
        ],
        patch_snippet="# Use ExternalSecret / CSI Secrets Store instead of plaintext secretGenerator literals",
    ),
)

INF_KST_003 = RuleMetadata(
    rule_id="INF-KST-003",
    title="Kustomize Images Overrides AI/ML Workload With Mutable :latest Tag",
    severity=Severity.MEDIUM,
    provider=CloudProvider.KUBERNETES,
    target_types=["kustomize_overlay"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A Kustomize `images` transformer overrides a pinned AI/ML container image tag or digest "
        "with a mutable tag (`:latest`, `:main`, or `:edge`), weakening supply-chain integrity."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin `images[].newTag` to an immutable release version or set `images[].digest` (`sha256:...`).",
        ],
        patch_snippet="images:\n  - name: vllm/vllm-openai\n    digest: sha256:<immutable-digest>",
    ),
)

INF_XFL_001 = RuleMetadata(
    rule_id="INF-XFL-001",
    title="Cross-File Tainted Input Reaches Imported SSRF/RCE/SQLi Sink",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["cross_file_taint"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "Untrusted API, MCP, or agent handler input flows across module boundaries into an "
        "imported helper function invoking an unsanitized SSRF, RCE, or SQLi sink."
    ),
    remediation=RemediationPatch(
        steps=[
            "Validate and sanitize untrusted arguments before calling helper modules, and enforce allowlists or parameterized APIs inside the sink helper.",
        ],
        patch_snippet="if not is_allowed_host(target_url):\n    raise ValueError('blocked host')",
    ),
)

INF_XFL_002 = RuleMetadata(
    rule_id="INF-XFL-002",
    title="Cross-File Shared Config Exports Hardcoded AI/Vector Credentials",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["cross_file_secret_config"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A shared Python or TypeScript configuration module exports hardcoded AI or vector DB "
        "credentials that are imported by downstream application or exposed API modules."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate the exposed credentials and load all keys from environment/secret-manager bindings rather than hardcoded constants.",
        ],
        patch_snippet='OPENAI_API_KEY = os.environ["OPENAI_API_KEY"]',
    ),
)


def _mk_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
    *,
    taint_trace: list[str] | None = None,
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
        taint_trace=taint_trace or [],
        confidence=Confidence.HIGH,
    )


def _eval_kst_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    regs = node.attributes.get("security_regressions", [])
    if not regs:
        return []
    return [_mk_finding(INF_KST_001, node, "; ".join(str(r) for r in regs))]


def _eval_kst_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    secs = node.attributes.get("plaintext_secrets", [])
    if not secs:
        return []
    return [_mk_finding(INF_KST_002, node, "; ".join(str(s) for s in secs))]


def _eval_kst_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    overrides = node.attributes.get("unpinned_image_overrides", [])
    if not overrides:
        return []
    return [_mk_finding(INF_KST_003, node, "; ".join(str(o) for o in overrides))]


def _eval_xfl_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    skind = str(node.attributes.get("sink_kind", "sink"))
    sname = str(node.attributes.get("sink_name", ""))
    caller = str(node.attributes.get("caller_file", ""))
    callee = str(node.attributes.get("callee_file", ""))
    trace = [str(x) for x in node.attributes.get("taint_trace", [])]
    return [
        _mk_finding(
            INF_XFL_001,
            node,
            f"Cross-file {skind} taint: {caller} -> {callee} ({sname})",
            taint_trace=trace,
        )
    ]


def _eval_xfl_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    sec_name = str(node.attributes.get("secret_name", "API_KEY"))
    src_file = str(node.attributes.get("source_file", ""))
    consumer = str(node.attributes.get("consumer_file", ""))
    preview = str(node.attributes.get("preview", ""))
    trace = [str(x) for x in node.metadata.get("taint_trace", [])]
    return [
        _mk_finding(
            INF_XFL_002,
            node,
            f"Shared hardcoded secret {sec_name} ({preview}) exported by {src_file} and imported in {consumer}",
            taint_trace=trace,
        )
    ]


def register_kustomize_crossfile_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_KST_001, _eval_kst_001)
    registry.register_rule(INF_KST_002, _eval_kst_002)
    registry.register_rule(INF_KST_003, _eval_kst_003)
    registry.register_rule(INF_XFL_001, _eval_xfl_001)
    registry.register_rule(INF_XFL_002, _eval_xfl_002)
