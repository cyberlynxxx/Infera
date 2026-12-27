"""Python AI/LLM application AST parser using the Python standard library `ast`."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath
from infera.parsers.taint import analyze_python_taint

_AI_IMPORT_ROOTS = frozenset(
    {
        "openai",
        "anthropic",
        "google",
        "langchain",
        "langchain_community",
        "langchain_experimental",
        "langchain_core",
        "langchain_openai",
        "langchain_anthropic",
        "crewai",
        "autogen",
        "transformers",
        "torch",
        "vllm",
        "litellm",
        "mcp",
        "qdrant_client",
        "chromadb",
        "pymilvus",
        "weaviate",
        "pinecone",
        "boto3",
        "sagemaker",
        "vertexai",
        "ollama",
        "diffusers",
        "huggingface_hub",
        "datasets",
    }
)

_DANGEROUS_TOOL_NAMES = frozenset(
    {
        "ShellTool",
        "BashProcess",
        "PythonREPLTool",
        "TerminalTool",
        "PythonAstREPLTool",
        "BashTool",
        "PowerShellTool",
    }
)

_UNSAFE_DESER_CALLS = {
    "pickle.load": "pickle.load",
    "pickle.loads": "pickle.loads",
    "dill.load": "dill.load",
    "dill.loads": "dill.loads",
    "joblib.load": "joblib.load",
    "cloudpickle.load": "cloudpickle.load",
    "cloudpickle.loads": "cloudpickle.loads",
}

_TRUST_REMOTE_FUNCS = frozenset(
    {"from_pretrained", "load_dataset", "snapshot_download"}
)

_LLM_VAR_TOKENS = (
    "response",
    "llm_output",
    "llm_out",
    "completion",
    "model_output",
    "model_out",
    "ai_reply",
    "ai_output",
    "answer",
    "generated_code",
    "generated",
    "tool_output",
    "agent_output",
    "reply",
    "prompt_result",
)

_TOOL_DECORATOR_TOKENS = ("tool",)
_EXEC_SINKS = frozenset({"eval", "exec", "os.system", "os.popen"})

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI key (sk-)", re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{16,}\b")),
    ("Anthropic key (sk-ant-)", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("HuggingFace token (hf_)", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")),
    ("Google/Gemini key (AIza)", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("AWS Access Key (AKIA)", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token (ghp_)", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
]

_PLACEHOLDER_MARKERS = (
    "changeme",
    "placeholder",
    "example",
    "your_",
    "your-",
    "<",
    ">",
    "dummy",
    "xxxx",
    "replace_me",
)

_LOCAL_HOST_TOKENS = ("localhost", "127.0.0.1", "::1", "0.0.0.0")
_RFC2606_EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")
_AI_HTTP_KEYWORDS = (
    "openai",
    "anthropic",
    "qdrant",
    "weaviate",
    "milvus",
    "chroma",
    "ollama",
    "vllm",
    "litellm",
    "mcp",
    "bedrock",
    "vertex",
    "huggingface",
    "api",
    "sse",
    "infer",
    "model",
)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _is_placeholder(val: str) -> bool:
    lower = val.strip().lower()
    return not lower or any(m in lower for m in _PLACEHOLDER_MARKERS)


def _match_secret_literal(val: str) -> str | None:
    if _is_placeholder(val):
        return None
    for label, pat in _SECRET_PATTERNS:
        if pat.search(val):
            return label
    return None


def _expr_references_llm_var(node: ast.AST) -> str | None:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            low = sub.id.lower()
            if any(tok in low for tok in _LLM_VAR_TOKENS):
                return sub.id
        elif isinstance(sub, ast.Attribute):
            low = sub.attr.lower()
            if any(tok in low for tok in _LLM_VAR_TOKENS):
                return _dotted_name(sub)
    return None


def _is_non_local_http_url(val: str) -> bool:
    low = val.strip().lower()
    if not low.startswith("http://"):
        return False
    after = low[len("http://") :]
    host_part = after.split("/", 1)[0].split(":", 1)[0]
    if not host_part or host_part in _LOCAL_HOST_TOKENS:
        return False
    return not any(
        host_part == dom or host_part.endswith(f".{dom}")
        for dom in _RFC2606_EXAMPLE_DOMAINS
    )


def _is_tool_decorator(dec: ast.AST) -> bool:
    if isinstance(dec, ast.Call):
        name = _dotted_name(dec.func).lower()
    else:
        name = _dotted_name(dec).lower()
    leaf = name.rsplit(".", 1)[-1]
    return leaf in _TOOL_DECORATOR_TOKENS


class _PythonAIInspector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.imports: list[str] = []
        self.frameworks: set[str] = set()
        self.models: list[str] = []
        self.endpoints: list[str] = []
        self.env_vars: list[str] = []
        self.hardcoded_secrets: list[dict[str, Any]] = []
        self.model_loaders: list[dict[str, Any]] = []
        self.agent_tools: list[dict[str, Any]] = []
        self.llm_exec_calls: list[dict[str, Any]] = []
        self.tls_bypasses: list[dict[str, Any]] = []
        self.plaintext_urls: list[dict[str, Any]] = []
        self._tool_func_depth = 0
        self._current_tool_name: str | None = None
        self._current_tool_calls: list[str] = []
        self._current_tool_has_allowlist = False

    def _record_import(self, mod: str) -> None:
        if not mod:
            return
        if mod not in self.imports:
            self.imports.append(mod)
        root = mod.split(".", 1)[0]
        if mod.startswith("google.genai") or mod.startswith("google.generativeai"):
            self.frameworks.add("google.genai")
        elif root in _AI_IMPORT_ROOTS and root != "google":
            # Avoid marking bare `import google` unless it's genai/cloud-ai.
            self.frameworks.add(root)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._record_import(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        self._record_import(mod)
        for alias in node.names:
            if alias.name in _DANGEROUS_TOOL_NAMES:
                self.agent_tools.append(
                    {
                        "name": alias.name,
                        "kind": "dangerous_tool_import",
                        "line": node.lineno,
                        "end_line": node.end_lineno or node.lineno,
                        "dangerous_calls": [alias.name],
                        "has_allowlist": False,
                    }
                )
            full = f"{mod}.{alias.name}" if mod else alias.name
            if mod.startswith("google") and alias.name in {"genai", "generativeai"}:
                self.frameworks.add("google.genai")
            if alias.name in {"sagemaker", "vertexai", "Bedrock"}:
                self.frameworks.add(full)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        target_names = [_dotted_name(t) for t in node.targets]
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            secret_label = _match_secret_literal(val)
            if secret_label:
                self.hardcoded_secrets.append(
                    {
                        "label": secret_label,
                        "target": ", ".join(n for n in target_names if n) or "literal",
                        "line": node.lineno,
                    }
                )
            if _is_non_local_http_url(val):
                t_low = " ".join(target_names).lower()
                if any(k in t_low or k in val.lower() for k in _AI_HTTP_KEYWORDS):
                    self.plaintext_urls.append(
                        {"url": val, "line": node.lineno, "context": t_low or "assignment"}
                    )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            label = _match_secret_literal(node.value.value)
            if label:
                self.hardcoded_secrets.append(
                    {
                        "label": label,
                        "target": _dotted_name(node.target) or "literal",
                        "line": node.lineno,
                    }
                )
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._inspect_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._inspect_func(node)

    def _inspect_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        is_tool = any(_is_tool_decorator(d) for d in node.decorator_list)
        if not is_tool:
            self.generic_visit(node)
            return

        # Check allowlist / sandbox heuristic inside tool body.
        src_tokens = " ".join(
            sub.id.lower() for sub in ast.walk(node) if isinstance(sub, ast.Name)
        )
        has_allowlist = any(
            tok in src_tokens for tok in ("allowlist", "allowed_commands", "whitelist", "sandbox")
        )
        prev_depth = self._tool_func_depth
        prev_name = self._current_tool_name
        prev_calls = self._current_tool_calls
        prev_allow = self._current_tool_has_allowlist

        self._tool_func_depth += 1
        self._current_tool_name = node.name
        self._current_tool_calls = []
        self._current_tool_has_allowlist = has_allowlist
        self.generic_visit(node)

        self.agent_tools.append(
            {
                "name": node.name,
                "kind": "tool_function",
                "line": node.lineno,
                "end_line": node.end_lineno or node.lineno,
                "dangerous_calls": list(self._current_tool_calls),
                "has_allowlist": has_allowlist,
            }
        )

        self._tool_func_depth = prev_depth
        self._current_tool_name = prev_name
        self._current_tool_calls = prev_calls
        self._current_tool_has_allowlist = prev_allow

    def visit_Call(self, node: ast.Call) -> None:
        call_name = _dotted_name(node.func)
        call_leaf = call_name.rsplit(".", 1)[-1]
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        line = node.lineno
        end_line = node.end_lineno or line

        # Track env var lookups
        if call_name in {"os.getenv", "os.environ.get"} and node.args:
            env_name = _const_str(node.args[0])
            if env_name and env_name not in self.env_vars:
                self.env_vars.append(env_name)

        # Track dangerous agent tools
        if call_leaf in _DANGEROUS_TOOL_NAMES:
            self.agent_tools.append(
                {
                    "name": call_leaf,
                    "kind": "dangerous_tool_instance",
                    "line": line,
                    "end_line": end_line,
                    "dangerous_calls": [call_leaf],
                    "has_allowlist": False,
                }
            )

        # Inside @tool function: track OS/exec calls
        if self._tool_func_depth > 0 and (
            call_name.startswith("subprocess.")
            or call_name in {"os.system", "os.popen", "eval", "exec"}
        ):
            self._current_tool_calls.append(call_name)

        # Model ID extraction
        for kw_key in ("model", "model_name", "model_id"):
            if kw_key in kw_map:
                mval = _const_str(kw_map[kw_key])
                if mval and mval not in self.models:
                    self.models.append(mval)

        # Endpoint URLs & plaintext HTTP
        for kw_key in ("base_url", "url", "host", "endpoint"):
            if kw_key in kw_map:
                uval = _const_str(kw_map[kw_key])
                if uval:
                    if uval not in self.endpoints:
                        self.endpoints.append(uval)
                    if _is_non_local_http_url(uval):
                        self.plaintext_urls.append(
                            {"url": uval, "line": line, "context": call_name}
                        )

        # Hardcoded keys passed as keyword args
        for kw in node.keywords:
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                label = _match_secret_literal(kw.value.value)
                if label:
                    self.hardcoded_secrets.append(
                        {
                            "label": label,
                            "target": f"{call_name}({kw.arg}=...)",
                            "line": line,
                        }
                    )

        # Also check first positional URL string in requests/httpx calls
        if node.args and (
            call_name.startswith(("requests.", "httpx.", "urllib."))
            or call_leaf in {"QdrantClient", "HttpClient", "WeaviateClient", "Client"}
        ):
            first_str = _const_str(node.args[0])
            if first_str and _is_non_local_http_url(first_str):
                self.plaintext_urls.append(
                    {"url": first_str, "line": line, "context": call_name}
                )

        # Unsafe deserialization: torch.load without weights_only=True
        if call_name == "torch.load" or call_name.endswith(".torch.load"):
            wo = _const_bool(kw_map.get("weights_only"))
            self.model_loaders.append(
                {
                    "call": "torch.load",
                    "line": line,
                    "end_line": end_line,
                    "unsafe_deser": wo is not True,
                    "reason": (
                        "torch.load() called without weights_only=True"
                        if wo is not True
                        else ""
                    ),
                    "trust_remote_code": False,
                    "model_id": _const_str(node.args[0]) if node.args else None,
                }
            )
        elif call_name in _UNSAFE_DESER_CALLS:
            self.model_loaders.append(
                {
                    "call": call_name,
                    "line": line,
                    "end_line": end_line,
                    "unsafe_deser": True,
                    "reason": f"unsafe deserialization via {call_name}()",
                    "trust_remote_code": False,
                    "model_id": None,
                }
            )
        elif call_name == "yaml.load":
            loader_node = kw_map.get("Loader")
            loader_name = _dotted_name(loader_node) if loader_node is not None else ""
            is_safe = any(
                s in loader_name for s in ("SafeLoader", "CSafeLoader", "BaseLoader")
            )
            if not is_safe:
                self.model_loaders.append(
                    {
                        "call": "yaml.load",
                        "line": line,
                        "end_line": end_line,
                        "unsafe_deser": True,
                        "reason": "yaml.load() without SafeLoader",
                        "trust_remote_code": False,
                        "model_id": None,
                    }
                )

        # HuggingFace trust_remote_code & model ID
        if call_leaf in _TRUST_REMOTE_FUNCS:
            trc = _const_bool(kw_map.get("trust_remote_code")) is True
            model_arg = _const_str(node.args[0]) if node.args else _const_str(kw_map.get("repo_id"))
            if model_arg and model_arg not in self.models:
                self.models.append(model_arg)
            self.model_loaders.append(
                {
                    "call": call_name or call_leaf,
                    "line": line,
                    "end_line": end_line,
                    "unsafe_deser": False,
                    "reason": (
                        f"{call_leaf}() called with trust_remote_code=True" if trc else ""
                    ),
                    "trust_remote_code": trc,
                    "model_id": model_arg,
                }
            )

        # Direct execution of LLM output
        if call_name in _EXEC_SINKS or call_name.startswith("subprocess."):
            for arg in node.args:
                hit_var = _expr_references_llm_var(arg)
                if hit_var:
                    self.llm_exec_calls.append(
                        {"call": call_name, "variable": hit_var, "line": line}
                    )
                    break
        elif call_leaf == "execute" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, (ast.JoinedStr, ast.BinOp, ast.Call)):
                hit_var = _expr_references_llm_var(arg0)
                if hit_var:
                    self.llm_exec_calls.append(
                        {"call": f"{call_name} (dynamic SQL)", "variable": hit_var, "line": line}
                    )

        # TLS verification bypass
        if "verify" in kw_map and _const_bool(kw_map["verify"]) is False:
            self.tls_bypasses.append(
                {"call": call_name, "reason": "verify=False disables TLS verification", "line": line}
            )
        if call_name.endswith("_create_unverified_context"):
            self.tls_bypasses.append(
                {
                    "call": call_name,
                    "reason": "unverified SSL context disables certificate checks",
                    "line": line,
                }
            )

        self.generic_visit(node)


class PythonASTParser(BaseParser):
    """Parses Python AI/LLM application files using stdlib `ast`."""

    def can_parse(self, path: Path) -> bool:
        return path.suffix.lower() == ".py"

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(source, filename=rel_path)
        except (OSError, SyntaxError):
            return []

        inspector = _PythonAIInspector()
        inspector.visit(tree)
        taint_flows = analyze_python_taint(tree, rel_path)

        is_relevant = bool(
            inspector.frameworks
            or inspector.hardcoded_secrets
            or inspector.model_loaders
            or inspector.agent_tools
            or inspector.llm_exec_calls
            or taint_flows
        )
        if not is_relevant:
            return []

        line_count = max(1, source.count("\n") + 1)
        app_addr = f"python_ai_app.{path.stem}"
        app_id = f"{scope}::{app_addr}"
        refs: list[str] = []
        nodes: list[ResourceNode] = []

        # Emit python_model_loader nodes
        for idx, loader in enumerate(inspector.model_loaders, start=1):
            l_addr = f"python_model_loader.{path.stem}_{idx}"
            l_id = f"{scope}::{l_addr}"
            refs.append(l_addr)
            nodes.append(
                ResourceNode(
                    id=l_id,
                    address=l_addr,
                    resource_type="python_model_loader",
                    name=f"{path.stem}:{loader['call']}",
                    provider=CloudProvider.PYTHON,
                    source=ResourceSource.PYTHON_AST,
                    attributes=loader,
                    references=[],
                    location=FileLocation(
                        file_path=rel_path,
                        start_line=int(loader["line"]),
                        end_line=int(loader["end_line"]),
                    ),
                    metadata={"scope": scope, "parent_app": app_id},
                )
            )

        # Emit python_agent_tool nodes (deduplicate import when instantiated in same file)
        instantiated_tool_names = {
            str(t["name"])
            for t in inspector.agent_tools
            if t.get("kind") == "dangerous_tool_instance"
        }
        deduped_tools = [
            t
            for t in inspector.agent_tools
            if not (
                t.get("kind") == "dangerous_tool_import"
                and str(t["name"]) in instantiated_tool_names
            )
        ]
        for idx, tool in enumerate(deduped_tools, start=1):
            t_addr = f"python_agent_tool.{path.stem}_{tool['name']}_{idx}"
            t_id = f"{scope}::{t_addr}"
            refs.append(t_addr)
            nodes.append(
                ResourceNode(
                    id=t_id,
                    address=t_addr,
                    resource_type="python_agent_tool",
                    name=str(tool["name"]),
                    provider=CloudProvider.PYTHON,
                    source=ResourceSource.PYTHON_AST,
                    attributes=tool,
                    references=[],
                    location=FileLocation(
                        file_path=rel_path,
                        start_line=int(tool["line"]),
                        end_line=int(tool["end_line"]),
                    ),
                    metadata={"scope": scope, "parent_app": app_id},
                )
            )

        app_attrs: dict[str, Any] = {
            "imports": inspector.imports,
            "frameworks": sorted(inspector.frameworks),
            "models": inspector.models,
            "endpoints": inspector.endpoints,
            "env_vars": inspector.env_vars,
            "hardcoded_secrets": inspector.hardcoded_secrets,
            "llm_exec_calls": inspector.llm_exec_calls,
            "tls_bypasses": inspector.tls_bypasses,
            "plaintext_urls": inspector.plaintext_urls,
            "taint_flows": taint_flows,
        }
        nodes.insert(
            0,
            ResourceNode(
                id=app_id,
                address=app_addr,
                resource_type="python_ai_app",
                name=path.name,
                provider=CloudProvider.PYTHON,
                source=ResourceSource.PYTHON_AST,
                attributes=app_attrs,
                references=refs,
                location=FileLocation(
                    file_path=rel_path,
                    start_line=1,
                    end_line=line_count,
                ),
                metadata={"scope": scope},
            ),
        )
        return nodes
