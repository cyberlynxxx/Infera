"""Python AI & Agentic Code AST security rules (INF-APP-001 .. INF-APP-006)."""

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
        provider=CloudProvider.PYTHON,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=loc,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_APP_001 = RuleMetadata(
    rule_id="INF-APP-001",
    title="Unsafe Model or Artifact Deserialization in Python Code",
    severity=Severity.CRITICAL,
    provider=CloudProvider.PYTHON,
    target_types=["python_model_loader"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "Python code loads a model or artifact using an unsafe deserializer (`torch.load` "
        "without `weights_only=True`, `pickle.load`/`loads`, `dill.load`, `joblib.load`, "
        "or `yaml.load` without `SafeLoader`), enabling arbitrary code execution."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pass `weights_only=True` to `torch.load(...)` or migrate weights to `safetensors`.",
            "Replace `pickle.load` / `yaml.load` with `json` or `yaml.safe_load`.",
        ],
        patch_snippet='weights = torch.load("weights.pt", weights_only=True)',
    ),
)

INF_APP_002 = RuleMetadata(
    rule_id="INF-APP-002",
    title="Remote Code Execution Enabled via `trust_remote_code=True`",
    severity=Severity.CRITICAL,
    provider=CloudProvider.PYTHON,
    target_types=["python_model_loader"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "HuggingFace `from_pretrained`, `load_dataset`, or `snapshot_download` sets "
        "`trust_remote_code=True`, allowing arbitrary Python code from the remote repo to execute."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove `trust_remote_code=True` and pin an immutable commit SHA `revision`.",
        ],
        patch_snippet=(
            'model = AutoModelForCausalLM.from_pretrained(\n'
            '    "org/model",\n'
            '    revision="<40-char-commit-sha>",\n'
            '    trust_remote_code=False,\n'
            ")"
        ),
    ),
)

INF_APP_003 = RuleMetadata(
    rule_id="INF-APP-003",
    title="Unrestricted OS or Code Execution Tool Exposed to AI Agent",
    severity=Severity.CRITICAL,
    provider=CloudProvider.PYTHON,
    target_types=["python_agent_tool"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "An AI agent imports or instantiates an unrestricted execution tool (`ShellTool`, "
        "`BashProcess`, `PythonREPLTool`, `TerminalTool`) or calls `subprocess`/`os.system` "
        "inside a `@tool` function without an explicit allowlist or sandbox."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove raw shell/REPL tools from production agents.",
            "Replace with narrowly scoped tool functions validating inputs against a strict allowlist inside a sandbox.",
        ],
        patch_snippet=(
            "ALLOWED_COMMANDS = {\"status\", \"version\"}\n"
            "@tool\n"
            "def safe_cmd(name: str) -> str:\n"
            "    if name not in ALLOWED_COMMANDS:\n"
            "        raise ValueError('Command not allowed')"
        ),
    ),
)

INF_APP_004 = RuleMetadata(
    rule_id="INF-APP-004",
    title="Direct Execution of LLM Output (`eval`/`exec`/`subprocess`/SQL)",
    severity=Severity.HIGH,
    provider=CloudProvider.PYTHON,
    target_types=["python_ai_app"],
    compliance=ComplianceMapping(owasp_llm=["LLM05"], mitre_atlas=["AML.T0051"]),
    description=(
        "Model output variables are passed directly into `eval()`, `exec()`, `subprocess`, "
        "`os.system()`, or dynamically formatted SQL `execute()`, allowing prompt injection to "
        "achieve arbitrary code execution or SQL injection."
    ),
    remediation=RemediationPatch(
        steps=[
            "Never execute raw LLM text with `eval`/`exec`/`subprocess`.",
            "Use structured JSON schemas with strict allowlists and parameterized SQL queries.",
        ],
        patch_snippet='cursor.execute("SELECT * FROM items WHERE name = %s", (validated_name,))',
    ),
)

INF_APP_005 = RuleMetadata(
    rule_id="INF-APP-005",
    title="Hardcoded AI or Cloud API Key in Python Source Code",
    severity=Severity.CRITICAL,
    provider=CloudProvider.PYTHON,
    target_types=["python_ai_app"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A high-confidence AI or cloud provider credential literal (`sk-`, `sk-ant-`, `hf_`, "
        "`AIza`, `AKIA`, `ghp_`) is hardcoded in Python source code."
    ),
    remediation=RemediationPatch(
        steps=[
            "Revoke and rotate the exposed API key immediately.",
            "Load credentials from environment variables or a managed secrets store.",
        ],
        patch_snippet='client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])',
    ),
)

INF_APP_006 = RuleMetadata(
    rule_id="INF-APP-006",
    title="TLS Verification Disabled or Plaintext HTTP in Python AI Client",
    severity=Severity.HIGH,
    provider=CloudProvider.PYTHON,
    target_types=["python_ai_app"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "The application disables TLS verification (`verify=False`, unverified SSL context) "
        "or sends AI/Vector/MCP requests over non-localhost plaintext `http://`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove `verify=False` and configure a trusted CA bundle if using internal PKI.",
            "Switch remote AI, Vector DB, and MCP URLs to `https://`.",
        ],
        patch_snippet='resp = requests.get("https://qdrant.internal.example:6333/collections", verify=True)',
    ),
)


def _eval_app_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    if not node.attributes.get("unsafe_deser"):
        return []
    reason = str(node.attributes.get("reason") or f"unsafe call {node.attributes.get('call')}")
    return [_make_finding(INF_APP_001, node, reason)]


def _eval_app_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    if not node.attributes.get("trust_remote_code"):
        return []
    reason = str(node.attributes.get("reason") or "trust_remote_code=True")
    return [_make_finding(INF_APP_002, node, reason)]


def _eval_app_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    calls = node.attributes.get("dangerous_calls", [])
    has_allowlist = bool(node.attributes.get("has_allowlist", False))
    if not calls or has_allowlist:
        return []
    return [
        _make_finding(
            INF_APP_003,
            node,
            f"tool '{node.name}' exposes unrestricted execution via {calls}",
        )
    ]


def _eval_app_004(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for entry in node.attributes.get("llm_exec_calls", []):
        if not isinstance(entry, dict):
            continue
        hits.append(
            _make_finding(
                INF_APP_004,
                node,
                f"{entry.get('call')} executes model variable '{entry.get('variable')}'",
                line=int(entry.get("line", 1)),
            )
        )
    return hits


def _eval_app_005(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for entry in node.attributes.get("hardcoded_secrets", []):
        if not isinstance(entry, dict):
            continue
        hits.append(
            _make_finding(
                INF_APP_005,
                node,
                f"{entry.get('label')} hardcoded in {entry.get('target')}",
                line=int(entry.get("line", 1)),
            )
        )
    return hits


def _eval_app_006(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for entry in node.attributes.get("tls_bypasses", []):
        if isinstance(entry, dict):
            hits.append(
                _make_finding(
                    INF_APP_006,
                    node,
                    f"{entry.get('call')}: {entry.get('reason')}",
                    line=int(entry.get("line", 1)),
                )
            )
    for entry in node.attributes.get("plaintext_urls", []):
        if isinstance(entry, dict):
            hits.append(
                _make_finding(
                    INF_APP_006,
                    node,
                    f"plaintext HTTP endpoint '{entry.get('url')}' in {entry.get('context')}",
                    line=int(entry.get("line", 1)),
                )
            )
    return hits


def register_python_ai_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_APP_001, _eval_app_001)
    registry.register_rule(INF_APP_002, _eval_app_002)
    registry.register_rule(INF_APP_003, _eval_app_003)
    registry.register_rule(INF_APP_004, _eval_app_004)
    registry.register_rule(INF_APP_005, _eval_app_005)
    registry.register_rule(INF_APP_006, _eval_app_006)
