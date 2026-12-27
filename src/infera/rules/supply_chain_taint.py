"""Python taint-flow & AI model supply-chain rules (INF-SUP-001 .. INF-SUP-005)."""

from __future__ import annotations

from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.model_supply_chain import find_legacy_weight_refs
from infera.rules.registry import RuleRegistry


def _make_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
    *,
    line: int | None = None,
    taint_trace: list[str] | None = None,
) -> Finding:
    loc = (
        node.location.model_copy(update={"start_line": line, "end_line": max(line, node.location.start_line)})
        if line is not None and line >= 1
        else node.location
    )
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        provider=node.provider,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=loc,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
        taint_trace=taint_trace or [],
    )


INF_SUP_001 = RuleMetadata(
    rule_id="INF-SUP-001",
    title="Tainted Prompt/User/MCP Input Flows to SSRF Sink",
    severity=Severity.CRITICAL,
    provider=CloudProvider.PYTHON,
    target_types=["python_ai_app"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "Untrusted input from a web route, MCP/agent tool argument, or LLM output flows "
        "without allowlist sanitization into an outbound HTTP client sink (`requests`, `httpx`, "
        "`urllib`), enabling SSRF and cloud metadata credential theft."
    ),
    remediation=RemediationPatch(
        steps=[
            "Validate target hostnames against an explicit allowlist and block link-local (`169.254.169.254`) and RFC1918 addresses.",
        ],
        patch_snippet=(
            "if host not in ALLOWED_HOSTS:\n"
            '    raise ValueError("Host not permitted")'
        ),
    ),
)

INF_SUP_002 = RuleMetadata(
    rule_id="INF-SUP-002",
    title="Tainted Prompt/User/MCP Input Flows to SQLi or Command/Path Sink",
    severity=Severity.CRITICAL,
    provider=CloudProvider.PYTHON,
    target_types=["python_ai_app"],
    compliance=ComplianceMapping(owasp_llm=["LLM05"], mitre_atlas=["AML.T0051"]),
    description=(
        "Untrusted input from a web route, MCP/agent tool argument, or LLM output reaches a "
        "SQL execution, OS command, `eval`/`exec`, or filesystem path sink without sanitization."
    ),
    remediation=RemediationPatch(
        steps=[
            "Use parameterized SQL queries, `shlex.quote` / arg-list `subprocess.run(..., shell=False)`, and strict path containment checks.",
        ],
        patch_snippet='cursor.execute("SELECT * FROM docs WHERE id = %s", (doc_id,))',
    ),
)

INF_SUP_003 = RuleMetadata(
    rule_id="INF-SUP-003",
    title="Unsafe Jinja2 SSTI Payload in Model Tokenizer / Chat Template",
    severity=Severity.CRITICAL,
    provider=CloudProvider.MULTI,
    target_types=["model_artifact_config"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A model `tokenizer_config.json` or `.jinja` chat template contains Jinja2 sandbox-escape "
        "or code-execution primitives (`__class__`, `__subclasses__`, `__globals__`, `os.popen`, "
        "`cycler`, `lipsum`), enabling Server-Side Template Injection during prompt rendering."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace the poisoned chat template with a verified upstream template and render with Jinja2 `SandboxedEnvironment`.",
        ],
        patch_snippet='# Use jinja2.sandbox.SandboxedEnvironment() for chat template rendering',
    ),
)

INF_SUP_004 = RuleMetadata(
    rule_id="INF-SUP-004",
    title="Unpinned or Floating AI/MCP Package Dependencies",
    severity=Severity.MEDIUM,
    provider=CloudProvider.MULTI,
    target_types=["ai_dependency_manifest"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "An AI/ML/MCP dependency manifest (`requirements*.txt`, `pyproject.toml`, `package.json`) "
        "declares floating or unpinned versions (`>=`, `^`, `~`, `*`, `latest`, or omitted version), "
        "exposing builds to upstream supply-chain hijacking."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin AI/MCP dependencies to exact versions (`==` / exact semver) and commit lockfiles with integrity hashes.",
        ],
        patch_snippet="openai==1.58.1\nlangchain==0.3.12",
    ),
)

INF_SUP_005 = RuleMetadata(
    rule_id="INF-SUP-005",
    title="Legacy Pickle-Based Model Weights Referenced Without Safetensors",
    severity=Severity.HIGH,
    provider=CloudProvider.MULTI,
    target_types=["model_weight_artifact", "python_model_loader"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "Legacy pickle-based weight artifacts (`.pt`, `.pth`, `.pkl`, `.bin`, `.ckpt`) are "
        "present or loaded instead of `.safetensors`, exposing inference hosts to arbitrary code "
        "execution during deserialization."
    ),
    remediation=RemediationPatch(
        steps=[
            "Convert and load model weights in `.safetensors` format, or enforce `torch.load(..., weights_only=True)`.",
        ],
        patch_snippet='from safetensors.torch import load_file\nweights = load_file("model.safetensors")',
    ),
)


def _eval_sup_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for flow in node.attributes.get("taint_flows", []):
        if isinstance(flow, dict) and flow.get("sink_kind") == "ssrf":
            hits.append(
                _make_finding(
                    INF_SUP_001,
                    node,
                    f"SSRF: {flow.get('source_desc')} -> {flow.get('sink_call')}()",
                    line=int(flow.get("sink_line", 1)),
                    taint_trace=[str(t) for t in flow.get("trace", [])],
                )
            )
    return hits


def _eval_sup_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for flow in node.attributes.get("taint_flows", []):
        if isinstance(flow, dict) and flow.get("sink_kind") in {"sqli", "cmd_or_path"}:
            hits.append(
                _make_finding(
                    INF_SUP_002,
                    node,
                    f"{str(flow.get('sink_kind')).upper()}: {flow.get('source_desc')} -> {flow.get('sink_call')}()",
                    line=int(flow.get("sink_line", 1)),
                    taint_trace=[str(t) for t in flow.get("trace", [])],
                )
            )
    return hits


def _eval_sup_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits = node.attributes.get("ssti_hits", [])
    if not hits:
        return []
    return [_make_finding(INF_SUP_003, node, f"unsafe Jinja2 template constructs: {', '.join(str(h) for h in hits)}")]


def _eval_sup_004(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    unpinned = [
        d for d in node.attributes.get("dependencies", []) if isinstance(d, dict) and d.get("unpinned")
    ]
    if not unpinned:
        return []
    names = ", ".join(f"{d['name']}{d.get('spec') or ''}" for d in unpinned[:6])
    extra = f" (+{len(unpinned) - 6} more)" if len(unpinned) > 6 else ""
    return [_make_finding(INF_SUP_004, node, f"floating/unpinned AI dependencies: {names}{extra}")]


def _eval_sup_005(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    if node.resource_type == "model_weight_artifact":
        if not node.attributes.get("has_safetensors", False):
            return [_make_finding(INF_SUP_005, node, f"legacy pickle weight artifact '{node.name}'")]
        return []
    if node.resource_type == "python_model_loader":
        mid = str(node.attributes.get("model_id") or "")
        refs = find_legacy_weight_refs(f"'{mid}'") if mid else []
        if refs and node.attributes.get("unsafe_deser"):
            return [_make_finding(INF_SUP_005, node, f"loads legacy pickle weight '{refs[0]}' without weights_only=True")]
    return []


def register_supply_chain_taint_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_SUP_001, _eval_sup_001)
    registry.register_rule(INF_SUP_002, _eval_sup_002)
    registry.register_rule(INF_SUP_003, _eval_sup_003)
    registry.register_rule(INF_SUP_004, _eval_sup_004)
    registry.register_rule(INF_SUP_005, _eval_sup_005)
