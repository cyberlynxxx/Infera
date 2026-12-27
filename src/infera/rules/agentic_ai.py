"""Agentic AI, MCP Server, and AI Gateway security rules (INF-AGT-001 .. INF-AGT-005)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from infera.graph.analyzer import get_env_map, is_publicly_exposed_workload
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import as_bool
from infera.rules.registry import RuleRegistry

_HIGH_RISK_MCP_TOOLS = ("shell", "bash", "exec", "terminal", "powershell", "cmd")
_UNSAFE_MCP_FLAGS = ("--allow-all", "--no-sandbox", "--dangerously-skip-permissions")
_SECRET_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})\b"
)
_SECRET_KEY_TOKENS = ("API_KEY", "TOKEN", "SECRET", "PASSWORD")
_WEAK_SECRET_VALUES = frozenset(
    {"changeme", "secret", "password", "admin", "default", "sk-1234", "123456"}
)
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", ""})
_GATEWAY_NAME_TOKENS = ("litellm", "open-webui", "openwebui", "dify", "langserve")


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


INF_AGT_001 = RuleMetadata(
    rule_id="INF-AGT-001",
    title="Remote MCP Server Exposed Without TLS or Authentication",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AGENTIC,
    target_types=["agentic_mcp_server", "docker_compose_service", "k8s_service"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A remote MCP (Model Context Protocol) server using SSE or Streamable HTTP is "
        "bound to `0.0.0.0` or served over plaintext `http://` on a non-localhost address "
        "without authentication headers or tokens."
    ),
    remediation=RemediationPatch(
        steps=[
            "Serve remote MCP endpoints exclusively over `https://` behind TLS termination.",
            "Enforce authentication via `Authorization: Bearer ${MCP_AUTH_TOKEN}` headers or OAuth/OIDC.",
        ],
        patch_snippet=(
            '{\n'
            '  "url": "https://mcp.internal.example/sse",\n'
            '  "headers": { "Authorization": "Bearer ${MCP_AUTH_TOKEN}" }\n'
            "}"
        ),
    ),
)

INF_AGT_002 = RuleMetadata(
    rule_id="INF-AGT-002",
    title="MCP Server Exposes Unrestricted Shell or Root Filesystem Tools",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AGENTIC,
    target_types=["agentic_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "An MCP server exposes high-risk execution tools (`shell`, `bash`, `exec`, `terminal`), "
        "mounts unrestricted filesystem roots (`/` or `~`), or passes `--allow-all` / "
        "`--no-sandbox` without explicit path or command allowlists."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove `--allow-all` and `--no-sandbox` flags and restrict filesystem tools to an explicit scoped directory.",
            "Replace generic shell tools with narrow, audited allowlisted actions.",
        ],
        patch_snippet=(
            '{\n'
            '  "command": "npx",\n'
            '  "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/allowed"]\n'
            "}"
        ),
    ),
)

INF_AGT_003 = RuleMetadata(
    rule_id="INF-AGT-003",
    title="Hardcoded Cloud or AI Provider Credentials Inside MCP Config",
    severity=Severity.HIGH,
    provider=CloudProvider.AGENTIC,
    target_types=["agentic_mcp_server"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "Plaintext cloud or AI provider credentials (`sk-`, `ghp_`, `AKIA`, `hf_`, `AIza`, "
        "or literal `API_KEY`/`TOKEN`/`SECRET` values) are hardcoded in an MCP server `env` block."
    ),
    remediation=RemediationPatch(
        steps=[
            "Rotate the exposed key or token immediately.",
            "Replace literal secret strings with environment-variable references (`${OPENAI_API_KEY}`).",
        ],
        patch_snippet=(
            '"env": {\n'
            '  "OPENAI_API_KEY": "${OPENAI_API_KEY}"\n'
            "}"
        ),
    ),
)

INF_AGT_004 = RuleMetadata(
    rule_id="INF-AGT-004",
    title="AI Gateway or Agent UI Exposed Without Master Key or Authentication",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AGENTIC,
    target_types=["agentic_gateway", "docker_compose_service", "k8s_deployment", "k8s_pod"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "An AI Gateway or Agent UI (LiteLLM, OpenWebUI, Dify, or LangServe) is exposed "
        "publicly without authentication enabled (`WEBUI_AUTH=false`, missing `master_key`, "
        "or weak/default `SECRET_KEY`)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `WEBUI_AUTH=true`, configure a strong secret-injected `LITELLM_MASTER_KEY` / `SECRET_KEY`, and avoid public `0.0.0.0` exposure.",
        ],
        patch_snippet=(
            "general_settings:\n"
            '  master_key: "os.environ/LITELLM_MASTER_KEY"'
        ),
    ),
)

INF_AGT_005 = RuleMetadata(
    rule_id="INF-AGT-005",
    title="Unrestricted Agentic Code Execution or Outbound Fetch Tool Enabled",
    severity=Severity.HIGH,
    provider=CloudProvider.AGENTIC,
    target_types=["agentic_gateway", "agentic_tool_binding"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0048"]),
    description=(
        "An agentic runtime enables unrestricted code execution (`enable_code_execution: true` "
        "without sandbox isolation) or outbound HTTP/fetch/browser tools without a domain allowlist."
    ),
    remediation=RemediationPatch(
        steps=[
            "Run code-interpreter tools inside an isolated sandbox (gVisor/Firecracker/container) with `sandbox: true`.",
            "Configure an explicit `allowed_domains` allowlist for HTTP, fetch, and browser tools.",
        ],
        patch_snippet=(
            "tools:\n"
            "  - name: web_fetch\n"
            '    type: "http"\n'
            '    allowed_domains: ["docs.internal.example"]\n'
            "    sandbox: true"
        ),
    ),
)


def _is_env_ref(val: str) -> bool:
    s = val.strip()
    return s.startswith(("${", "os.environ/", "$")) or s.startswith("env:")


def _eval_agt_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if node.resource_type == "agentic_mcp_server":
        url = str(node.attributes.get("url") or "").strip()
        transport = str(node.attributes.get("transport") or "").lower()
        if not url and transport not in {"sse", "http", "streamable-http"}:
            return []
        if url:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            is_local = host in _LOCAL_HOSTS
            if parsed.scheme == "http" and not is_local:
                issues.append(f"non-TLS remote MCP URL ({url})")
            if host == "0.0.0.0":
                issues.append("MCP server bound to 0.0.0.0")
            headers = node.attributes.get("headers", {})
            has_auth_header = isinstance(headers, dict) and any(
                k.lower() in {"authorization", "x-api-key", "api-key"}
                for k in headers
            )
            has_auth_token = bool(node.attributes.get("auth") or node.attributes.get("token"))
            if not is_local and not (has_auth_header or has_auth_token):
                issues.append("remote MCP server lacks Authorization/API-key header")
    else:
        if "mcp" not in node.name.lower() and "mcp" not in str(node.attributes.get("image", "")).lower():
            return []
        exposed, exp_ev = is_publicly_exposed_workload(node, graph)
        if exposed:
            env = get_env_map(node)
            if not any(k.upper() in {"MCP_AUTH_TOKEN", "API_KEY", "AUTH_TOKEN"} for k in env):
                issues.append(f"{exp_ev}; missing MCP auth token")

    return [_make_finding(INF_AGT_001, node, "; ".join(issues))] if issues else []


def _eval_agt_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    name_lower = node.name.lower()
    cmd = str(node.attributes.get("command") or "").lower()
    args = [str(a) for a in node.attributes.get("args", [])] if isinstance(node.attributes.get("args"), list) else []
    args_joined = " ".join(args).lower()
    issues: list[str] = []

    if any(tok in name_lower or tok in cmd or tok in args_joined for tok in _HIGH_RISK_MCP_TOOLS):
        has_allowlist = bool(
            node.attributes.get("allowed_commands")
            or node.attributes.get("command_allowlist")
            or "--allowed-commands" in args_joined
        )
        if not has_allowlist:
            issues.append("high-risk shell/exec MCP tool exposed without command allowlist")

    for flag in _UNSAFE_MCP_FLAGS:
        if flag in args_joined:
            issues.append(f"unsafe flag '{flag}' enabled")

    if "filesystem" in name_lower or "filesystem" in args_joined:
        has_root = any(a.strip() in {"/", "~", "C:\\", "C:/"} for a in args)
        has_allowlist = bool(
            node.attributes.get("allowed_paths") or node.attributes.get("allowedDirectories")
        )
        if has_root and not has_allowlist:
            issues.append("filesystem MCP server grants unrestricted root/home access")

    return [_make_finding(INF_AGT_002, node, "; ".join(dict.fromkeys(issues)))] if issues else []


def _eval_agt_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    env = node.attributes.get("env", {})
    if not isinstance(env, dict):
        return []
    hits: list[str] = []
    for k, v in env.items():
        val = str(v).strip()
        if not val or _is_env_ref(val):
            continue
        if _SECRET_PREFIX_RE.search(val):
            hits.append(f"hardcoded credential prefix in env.{k}")
        elif any(tok in str(k).upper() for tok in _SECRET_KEY_TOKENS) and len(val) >= 8:
            hits.append(f"hardcoded secret literal in env.{k}")
    return [_make_finding(INF_AGT_003, node, "; ".join(dict.fromkeys(hits)))] if hits else []


def _is_gateway_node(node: ResourceNode) -> bool:
    if node.resource_type == "agentic_gateway":
        return True
    name_img = f"{node.name} {node.attributes.get('image', '')}".lower()
    if node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if isinstance(c, dict):
                name_img += f" {c.get('image', '')} {c.get('name', '')}".lower()
    return any(tok in name_img for tok in _GATEWAY_NAME_TOKENS)


def _eval_agt_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not _is_gateway_node(node):
        return []
    issues: list[str] = []

    if node.resource_type == "agentic_gateway":
        attrs = node.attributes
        raw_gen = attrs.get("general_settings")
        gen: dict[str, object] = raw_gen if isinstance(raw_gen, dict) else {}
        if "model_list" in attrs or "general_settings" in attrs:
            mk = gen.get("master_key") or attrs.get("master_key")
            if not mk:
                issues.append("LiteLLM config missing general_settings.master_key")
            elif str(mk).strip().lower() in _WEAK_SECRET_VALUES:
                issues.append("LiteLLM master_key uses weak/default value")
        secret_key = attrs.get("secret_key") or attrs.get("SECRET_KEY")
        if secret_key and str(secret_key).strip().lower() in _WEAK_SECRET_VALUES:
            issues.append("AI gateway uses weak/default SECRET_KEY")
        if as_bool(attrs.get("auth_enabled")) is False or as_bool(attrs.get("WEBUI_AUTH")) is False:
            issues.append("gateway authentication explicitly disabled")
        return [_make_finding(INF_AGT_004, node, "; ".join(issues))] if issues else []

    exposed, exp_ev = is_publicly_exposed_workload(node, graph)
    if not exposed:
        return []
    env = get_env_map(node)
    env_upper = {k.upper(): v for k, v in env.items()}
    name_img = f"{node.name} {node.attributes.get('image', '')}".lower()
    if ("open-webui" in name_img or "openwebui" in name_img) and as_bool(env_upper.get("WEBUI_AUTH")) is False:
        issues.append(f"OpenWebUI exposed with WEBUI_AUTH=false ({exp_ev})")
    if "dify" in name_img:
        sk = env_upper.get("SECRET_KEY", "").strip().lower()
        if not sk or sk in _WEAK_SECRET_VALUES:
            issues.append(f"Dify exposed with missing/default SECRET_KEY ({exp_ev})")
    if "litellm" in name_img and not env_upper.get("LITELLM_MASTER_KEY") and not env_upper.get("MASTER_KEY"):
        issues.append(f"LiteLLM exposed without LITELLM_MASTER_KEY ({exp_ev})")

    return [_make_finding(INF_AGT_004, node, "; ".join(issues))] if issues else []


def _eval_agt_005(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    attrs = node.attributes
    issues: list[str] = []

    if as_bool(attrs.get("enable_code_execution")) is True and as_bool(attrs.get("sandbox"), default=False) is not True:
        issues.append("enable_code_execution=true without sandbox isolation")

    ttype = f"{attrs.get('type', '')} {node.name}".lower()
    if any(tok in ttype for tok in ("http", "fetch", "browser", "web_search", "curl")):
        has_allow = bool(attrs.get("allowed_domains") or attrs.get("domain_allowlist") or attrs.get("egress_proxy"))
        if not has_allow:
            issues.append(f"outbound tool '{node.name}' lacks domain allowlist or egress proxy")

    if as_bool(attrs.get("allow_outbound_network")) is True and not attrs.get("allowed_domains"):
        issues.append("allow_outbound_network=true without allowed_domains")

    return [_make_finding(INF_AGT_005, node, "; ".join(issues))] if issues else []


def register_agentic_ai_rules(registry: RuleRegistry) -> None:
    """Register all Agentic AI, MCP, and AI Gateway rules (INF-AGT-001 .. INF-AGT-005)."""
    registry.register_rule(INF_AGT_001, _eval_agt_001)
    registry.register_rule(INF_AGT_002, _eval_agt_002)
    registry.register_rule(INF_AGT_003, _eval_agt_003)
    registry.register_rule(INF_AGT_004, _eval_agt_004)
    registry.register_rule(INF_AGT_005, _eval_agt_005)
