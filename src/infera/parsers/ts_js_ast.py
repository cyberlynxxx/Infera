"""Deterministic TypeScript / JavaScript AI & MCP parser (stdlib only)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_SKIP_DIR_PARTS = frozenset({"node_modules", "dist", ".next", "build", "coverage", ".turbo"})

_IMPORT_RE = re.compile(
    r"""(?:import\s+[^'"]*from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
)
_AI_PKG_PREFIXES = (
    "openai",
    "@anthropic-ai/sdk",
    "ai",
    "@ai-sdk/",
    "@langchain/",
    "@modelcontextprotocol/sdk",
    "@qdrant/js-client-rest",
    "chromadb",
    "weaviate-ts-client",
    "ollama",
    "langchain",
)

_MODEL_RE = re.compile(
    r"""(?:model|modelName)\s*:\s*['"]([^'"]+)['"]|\b(?:openai|anthropic)\s*\(\s*['"]([^'"]+)['"]\s*\)"""
)
_SECRET_LITERAL_RE = re.compile(
    r"""\b(sk-(?!ant-)[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"""
)
_CLIENT_ENV_SECRET_RE = re.compile(
    r"""\b((?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|OPENAI|ANTHROPIC|GEMINI)[A-Z0-9_]*)\b"""
)
_EXEC_CALL_RE = re.compile(
    r"""(?<![.\w$])(child_process\.)?(execSync|exec|spawn|spawnSync)\s*\(([^;\n]*)\)"""
)
_CHILD_PROC_IMPORT_RE = re.compile(
    r"""(?:node:)?child_process"""
)
_EVAL_CALL_RE = re.compile(r"""(?<![.\w$])(eval|new\s+Function)\s*\(([^;\n]*)\)""")
_UNSAFE_DOM_RE = re.compile(r"""dangerouslySetInnerHTML|\.innerHTML\s*=""")
_SQL_TEMPLATE_RE = re.compile(r"""`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`""", re.I)
_URL_RE = re.compile(r"""https?://[A-Za-z0-9._:-]+(?:/[^\s'"`)]*)?""")
_LLM_VAR_TOKENS = ("llm", "completion", "response", "reply", "answer", "output", "message", "assistant", "generated", "result")
_PLACEHOLDER_MARKERS = ("changeme", "placeholder", "example", "your_", "your-", "<", ">", "dummy", "xxxx")


def _strip_comments_keep_lines(source: str) -> str:
    """Remove // and /* ... */ comments while preserving newline count for exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str: str | None = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_ai_pkg(pkg: str) -> bool:
    low = pkg.strip().lower()
    return any(low == p or low.startswith(p if p.endswith("/") else f"{p}/") for p in _AI_PKG_PREFIXES)


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    return any(m in low for m in _PLACEHOLDER_MARKERS)


class TSJSParser(BaseParser):
    """Parses TypeScript/JavaScript AI and MCP source files."""

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() not in {".ts", ".tsx", ".js", ".mjs"}:
            return False
        if path.name.lower().endswith(".d.ts"):
            return False
        return not any(part in _SKIP_DIR_PARTS for part in path.parts)

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        cleaned = _strip_comments_keep_lines(raw)
        lines = cleaned.splitlines()

        imports: list[str] = []
        frameworks: list[str] = []
        for m in _IMPORT_RE.finditer(cleaned):
            pkg = m.group(1)
            if pkg not in imports:
                imports.append(pkg)
            if _is_ai_pkg(pkg) and pkg not in frameworks:
                frameworks.append(pkg)

        is_mcp = any("@modelcontextprotocol" in i for i in imports) or (
            "SSEServerTransport" in cleaned
            or "StreamableHTTPServerTransport" in cleaned
            or "CallToolRequestSchema" in cleaned
        )

        models: list[str] = []
        client_exposures: list[dict[str, Any]] = []
        mcp_shell_execs: list[dict[str, Any]] = []
        llm_eval_calls: list[dict[str, Any]] = []
        unauth_mcp_servers: list[dict[str, Any]] = []
        unsafe_outputs: list[dict[str, Any]] = []
        endpoints: list[str] = []

        lower_all = cleaned.lower()
        has_auth_guard = any(
            tok in lower_all
            for tok in ("authorization", "x-api-key", "verifytoken", "bearer ", "req.headers.auth", "authmiddleware")
        )
        has_mcp_http = any(
            tok in cleaned
            for tok in ("SSEServerTransport", "StreamableHTTPServerTransport", "/sse", "/mcp")
        )
        listens_public = bool(re.search(r"""\.listen\s*\([^)]*(?:['"]0\.0\.0\.0['"]|,\s*\)|^\s*\d+\s*\))""", cleaned))

        has_child_process = bool(_CHILD_PROC_IMPORT_RE.search(cleaned))

        for idx, line in enumerate(lines, start=1):
            for mm in _MODEL_RE.finditer(line):
                mv = mm.group(1) or mm.group(2)
                if mv and mv not in models:
                    models.append(mv)

            if "dangerouslyAllowBrowser" in line and "true" in line:
                client_exposures.append(
                    {"reason": "dangerouslyAllowBrowser: true exposes API key to browser", "line": idx}
                )
            for cm in _CLIENT_ENV_SECRET_RE.finditer(line):
                client_exposures.append(
                    {"reason": f"client-exposed env secret '{cm.group(1)}'", "line": idx}
                )
            for sm in _SECRET_LITERAL_RE.finditer(line):
                val = sm.group(1)
                if not _is_placeholder(val):
                    client_exposures.append(
                        {"reason": f"hardcoded AI/cloud key literal ({val[:6]}...)", "line": idx}
                    )

            for em in _EXEC_CALL_RE.finditer(line):
                prefix, fn, args = em.group(1), em.group(2), em.group(3)
                if not prefix and not has_child_process:
                    continue
                if fn in {"spawn", "spawnSync"} and "shell" not in args:
                    continue
                if any(tok in args for tok in ("${", "+", "req.", "args.", "input", "cmd", "command", "params", "query", "prompt")):
                    mcp_shell_execs.append(
                        {"call": fn, "reason": f"{fn}() invoked with dynamic argument", "line": idx}
                    )
                elif is_mcp:
                    mcp_shell_execs.append(
                        {"call": fn, "reason": f"{fn}() invoked inside MCP server", "line": idx}
                    )

            for evm in _EVAL_CALL_RE.finditer(line):
                ev_fn, ev_args = evm.group(1), evm.group(2).lower()
                if any(tok in ev_args for tok in _LLM_VAR_TOKENS):
                    llm_eval_calls.append(
                        {"call": ev_fn, "reason": f"{ev_fn}() executes LLM output", "line": idx}
                    )

            if _UNSAFE_DOM_RE.search(line) and any(tok in line.lower() for tok in _LLM_VAR_TOKENS):
                unsafe_outputs.append(
                    {"kind": "dom_xss", "reason": "unsanitized LLM output rendered into DOM", "line": idx}
                )
            if _SQL_TEMPLATE_RE.search(line) and any(tok in line.lower() for tok in _LLM_VAR_TOKENS):
                unsafe_outputs.append(
                    {"kind": "sql_injection", "reason": "raw SQL template literal interpolates LLM output", "line": idx}
                )

            for um in _URL_RE.finditer(line):
                u = um.group(0)
                if u not in endpoints:
                    endpoints.append(u)

        if has_mcp_http and (listens_public or "0.0.0.0" in cleaned) and not has_auth_guard:
            listen_line = next(
                (i for i, ln in enumerate(lines, start=1) if ".listen" in ln or "0.0.0.0" in ln or "SSEServerTransport" in ln),
                1,
            )
            unauth_mcp_servers.append(
                {
                    "reason": "remote HTTP/SSE MCP server bound publicly without authentication middleware",
                    "line": listen_line,
                }
            )

        is_relevant = bool(frameworks or is_mcp or client_exposures)
        if not is_relevant:
            return []

        total_lines = max(1, raw.count("\n") + 1)
        rtype = "ts_mcp_server" if is_mcp else "ts_ai_app"
        addr = f"{rtype}.{path.stem}"
        attrs: dict[str, Any] = {
            "imports": imports,
            "frameworks": frameworks,
            "models": models,
            "endpoints": endpoints,
            "client_secret_exposures": client_exposures,
            "mcp_shell_execs": mcp_shell_execs,
            "llm_eval_calls": llm_eval_calls,
            "unauth_mcp_servers": unauth_mcp_servers,
            "unsafe_outputs": unsafe_outputs,
            "is_mcp": is_mcp,
        }
        return [
            ResourceNode(
                id=f"{scope}::{addr}",
                address=addr,
                resource_type=rtype,
                name=path.name,
                provider=CloudProvider.TYPESCRIPT,
                source=ResourceSource.TS_JS,
                attributes=attrs,
                references=[],
                location=FileLocation(
                    file_path=rel_path,
                    start_line=1,
                    end_line=total_lines,
                ),
                metadata={"scope": scope},
            )
        ]
