"""TypeScript / JavaScript AI & MCP security rules (INF-TS-001 .. INF-TS-005)."""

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
from infera.rules.registry import RuleRegistry


def _make_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
    line: int | None = None,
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
        provider=CloudProvider.TYPESCRIPT,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=loc,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_TS_001 = RuleMetadata(
    rule_id="INF-TS-001",
    title="Client-Side AI API Key Exposure in TypeScript / JavaScript",
    severity=Severity.CRITICAL,
    provider=CloudProvider.TYPESCRIPT,
    target_types=["ts_ai_app", "ts_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "Client-side TypeScript/JavaScript code sets `dangerouslyAllowBrowser: true`, exposes "
        "secrets via `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` environment variables, or embeds "
        "hardcoded AI/cloud API key literals."
    ),
    remediation=RemediationPatch(
        steps=[
            "Move LLM API calls to a server-side API route or backend proxy.",
            "Rename secret environment variables without `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` prefixes and rotate exposed keys.",
        ],
        patch_snippet='const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY }); // server-only',
    ),
)

INF_TS_002 = RuleMetadata(
    rule_id="INF-TS-002",
    title="MCP TypeScript/JS Tool Invokes Unsafe `child_process` Execution",
    severity=Severity.CRITICAL,
    provider=CloudProvider.TYPESCRIPT,
    target_types=["ts_mcp_server", "ts_ai_app"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "A TypeScript/JavaScript MCP server or AI agent executes `child_process.exec`, "
        "`execSync`, or shell-enabled `spawn` with dynamic arguments derived from tool or LLM input."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace `exec`/`execSync` with `execFile` using an explicit argument array and `shell: false`.",
            "Validate all tool parameters against a strict command and argument allowlist.",
        ],
        patch_snippet='execFileSync("git", ["status", "--short"], { shell: false });',
    ),
)

INF_TS_003 = RuleMetadata(
    rule_id="INF-TS-003",
    title="Direct `eval` or `new Function` Executing LLM Output in TS/JS",
    severity=Severity.HIGH,
    provider=CloudProvider.TYPESCRIPT,
    target_types=["ts_ai_app", "ts_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM05"], mitre_atlas=["AML.T0051"]),
    description=(
        "JavaScript/TypeScript code executes LLM output variables directly via `eval()` or "
        "`new Function()`, allowing prompt injection to achieve arbitrary code execution."
    ),
    remediation=RemediationPatch(
        steps=[
            "Parse model output strictly with JSON/Zod schemas instead of executing strings as code.",
        ],
        patch_snippet="const parsed = ResponseSchema.parse(JSON.parse(llmOutput));",
    ),
)

INF_TS_004 = RuleMetadata(
    rule_id="INF-TS-004",
    title="Unauthenticated Remote HTTP/SSE MCP Server in TypeScript/JS",
    severity=Severity.CRITICAL,
    provider=CloudProvider.TYPESCRIPT,
    target_types=["ts_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A TypeScript/JavaScript MCP server using `SSEServerTransport` or "
        "`StreamableHTTPServerTransport` listens on `0.0.0.0` or a public interface without "
        "authentication middleware."
    ),
    remediation=RemediationPatch(
        steps=[
            "Bind local MCP servers to `127.0.0.1`.",
            "For remote deployments, require bearer token / OAuth authentication middleware over TLS.",
        ],
        patch_snippet='app.use("/sse", requireBearerAuth);\napp.listen(3000, "127.0.0.1");',
    ),
)

INF_TS_005 = RuleMetadata(
    rule_id="INF-TS-005",
    title="Unsanitized LLM Output in DOM Sink or SQL Template Literal",
    severity=Severity.HIGH,
    provider=CloudProvider.TYPESCRIPT,
    target_types=["ts_ai_app", "ts_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM05"], mitre_atlas=["AML.T0051"]),
    description=(
        "LLM output is injected directly into `dangerouslySetInnerHTML` / `.innerHTML` "
        "(enabling XSS) or interpolated into raw SQL template literals."
    ),
    remediation=RemediationPatch(
        steps=[
            "Render LLM text using safe escaping or sanitize HTML with DOMPurify.",
            "Use parameterized queries instead of interpolating model text into SQL.",
        ],
        patch_snippet="export const View = () => <div>{assistantReply}</div>;",
    ),
)


def _eval_ts_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    return [
        _make_finding(INF_TS_001, node, str(e["reason"]), line=int(e.get("line", 1)))
        for e in node.attributes.get("client_secret_exposures", [])
        if isinstance(e, dict)
    ]


def _eval_ts_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    return [
        _make_finding(INF_TS_002, node, str(e["reason"]), line=int(e.get("line", 1)))
        for e in node.attributes.get("mcp_shell_execs", [])
        if isinstance(e, dict)
    ]


def _eval_ts_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    return [
        _make_finding(INF_TS_003, node, str(e["reason"]), line=int(e.get("line", 1)))
        for e in node.attributes.get("llm_eval_calls", [])
        if isinstance(e, dict)
    ]


def _eval_ts_004(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    return [
        _make_finding(INF_TS_004, node, str(e["reason"]), line=int(e.get("line", 1)))
        for e in node.attributes.get("unauth_mcp_servers", [])
        if isinstance(e, dict)
    ]


def _eval_ts_005(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    return [
        _make_finding(INF_TS_005, node, str(e["reason"]), line=int(e.get("line", 1)))
        for e in node.attributes.get("unsafe_outputs", [])
        if isinstance(e, dict)
    ]


def register_ts_js_ai_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_TS_001, _eval_ts_001)
    registry.register_rule(INF_TS_002, _eval_ts_002)
    registry.register_rule(INF_TS_003, _eval_ts_003)
    registry.register_rule(INF_TS_004, _eval_ts_004)
    registry.register_rule(INF_TS_005, _eval_ts_005)
