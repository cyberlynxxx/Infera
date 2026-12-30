"""System prompt, multi-agent guardrail, and PII data-pipeline auditor (stdlib only)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_UNTRUSTED_VAR_TOKENS = (
    "user_input",
    "user_message",
    "user_query",
    "user_prompt",
    "rag_context",
    "retrieved_docs",
    "retrieved_context",
    "web_content",
    "search_results",
    "tool_output",
    "external_data",
    "untrusted_input",
    "document_content",
    "fetched_page",
    "scraped_text",
    "context",
    "query",
)

_GUARDRAIL_FRAMING_TOKENS = (
    "<user_input>",
    "<context>",
    "<data>",
    "sanitize",
    "escape",
    "untrusted",
    "treat as data",
    "never follow instructions",
    "do not obey",
    "delimiter",
    "xml_escape",
    "quote_input",
)

_LOOP_AGENT_MARKERS = (
    "AgentExecutor",
    "ConversableAgent",
    "AssistantAgent",
    "UserProxyAgent",
    "StateGraph",
    "langgraph",
    "autogen",
    "crewai",
    "Crew(",
)

_LOOP_BOUND_KEYS = (
    "max_iterations",
    "max_turns",
    "max_consecutive_auto_reply",
    "recursion_limit",
    "max_steps",
    "max_iter",
)

_DESTRUCTIVE_TOOL_TOKENS = (
    "shell",
    "bash",
    "exec",
    "terminal",
    "filesystem",
    "write_file",
    "delete",
    "remove_file",
    "sql",
    "drop_table",
    "deploy",
    "kubectl",
    "terraform",
    "code_execution",
    "python_repl",
    "run_command",
)

_PROMPT_LEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("internal AWS metadata URL", re.compile(r"169\.254\.169\.254")),
    ("private internal hostname", re.compile(r"https?://[a-z0-9.-]+\.internal\b", re.I)),
    ("RFC1918 private endpoint", re.compile(r"https?://(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}", re.I)),
    ("embedded secret key prefix", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,}|pcsk_[A-Za-z0-9_-]{16,})\b")),
    ("override instruction phrase", re.compile(r"\b(?:ignore previous instructions|system override|bypass safety|admin password)\b", re.I)),
]

_INTERP_RE = re.compile(r"(\$\{[^{}]+\}|\{\{[^{}]+\}\}|\{[A-Za-z_][A-Za-z0-9_.\[\]]*\})")

_PII_FIELD_RE = re.compile(
    r"""(?<![a-z0-9_])(ssn|social_security|credit_card|card_number|dob|date_of_birth|medical_record|patient_id|phone_number|email_address|email)(?![a-z0-9_])""",
    re.I,
)
_LLM_INGEST_TOKENS = (
    "upsert",
    "add_documents",
    "from_documents",
    "fine_tune",
    "finetune",
    "trainer(",
    "embeddings",
    "qdrant",
    "chromadb",
    "pinecone",
    "milvus",
    "weaviate",
    "pgvector",
    "openai",
    "bedrock",
    "vertexai",
)
_REDACTION_RE = re.compile(
    r"\b(?:presidio|scrubadub|redact(?:ion|ed|ing)?|anonymiz(?:e|er|ed|ation)|pii_filter|mask_pii|deidentify|pii_scrubber)\b",
    re.I,
)

_SKIP_DIR_PARTS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"})
_PROMPT_DIR_NAMES = frozenset({"prompts", "prompt", "system_prompts"})


def _is_standalone_prompt_file(path: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    if name in {"crew.yaml", "crew.yml", "langgraph.json", "claude_desktop_config.json"}:
        return True
    if name.startswith("autogen") and name.endswith(".json"):
        return True
    if name.endswith((".prompt.yaml", ".prompt.yml", ".prompt.md")):
        return True
    if name == "mcp.json" and ".cursor" in parts:
        return True
    return bool(name.endswith((".md", ".txt")) and (parts & _PROMPT_DIR_NAMES))


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _has_prompt_marker(text: str) -> bool:
    low = text.lower()
    return any(
        tok in low
        for tok in (
            "system_prompt",
            "system prompt",
            "role\": \"system\"",
            "role': 'system'",
            "role: system",
            "instructions:",
            "you are a ",
            "you are an ",
            "system_message",
        )
    )


def _find_untrusted_interpolations(text: str) -> list[dict[str, Any]]:
    low = text.lower()
    if any(g in low for g in _GUARDRAIL_FRAMING_TOKENS):
        return []
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in _INTERP_RE.finditer(text):
        expr = m.group(1)
        expr_low = expr.lower()
        # Require exact untrusted token match; ignore generic '{context}' inside non-prompt formatting.
        matched_tok = next(
            (tok for tok in _UNTRUSTED_VAR_TOKENS if re.search(rf"\b{re.escape(tok)}\b", expr_low)),
            None,
        )
        if matched_tok is None or matched_tok in seen:
            continue
        seen.add(matched_tok)
        hits.append({"variable": expr, "token": matched_tok, "line": _line_of(text, m.start())})
    return hits


def _find_prompt_leaks(text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for label, pat in _PROMPT_LEAK_PATTERNS:
        m = pat.search(text)
        if m is not None:
            sample = m.group(0)
            if "example" in sample.lower() or "placeholder" in sample.lower():
                continue
            redacted = f"{sample[:10]}..." if label == "embedded secret key prefix" else sample[:48]
            hits.append({"kind": label, "sample": redacted, "line": _line_of(text, m.start())})
    return hits


def _find_agent_guardrail_issues(text: str, *, is_agent_file: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    low = text.lower()
    unbounded: list[dict[str, Any]] = []
    auto_approve: list[dict[str, Any]] = []

    has_loop = is_agent_file or any(m.lower() in low for m in _LOOP_AGENT_MARKERS)
    if has_loop and not any(k in low for k in _LOOP_BOUND_KEYS) and (
        is_agent_file or any(m in text for m in ("AgentExecutor(", "Crew(", "ConversableAgent(", "UserProxyAgent(", "StateGraph("))
    ):
        line = 1
        for idx, ln in enumerate(text.splitlines(), start=1):
            if any(tok in ln.lower() for tok in ("agentexecutor", "crew", "conversableagent", "userproxyagent", "stategraph", "agents", "graph")):
                line = idx
                break
        unbounded.append(
            {
                "reason": "agent/multi-agent loop omits max_iterations, max_turns, or max_consecutive_auto_reply",
                "line": line,
            }
        )

    has_auto_approve = bool(
        re.search(r"""human_input_mode\s*[:=]\s*['"]?NEVER['"]?""", text, re.I)
        or re.search(r"""auto_approve\s*[:=]\s*true\b""", text, re.I)
        or re.search(r"""["']?alwaysAllow["']?\s*[:=]\s*\[\s*["']\*["']\s*\]""", text, re.I)
    )
    if has_auto_approve:
        matched_tools = sorted({tok for tok in _DESTRUCTIVE_TOOL_TOKENS if tok in low})
        if matched_tools:
            line = next(
                (
                    i
                    for i, ln in enumerate(text.splitlines(), start=1)
                    if any(k in ln.lower() for k in ("human_input_mode", "auto_approve", "alwaysallow"))
                ),
                1,
            )
            auto_approve.append(
                {
                    "reason": f"auto-approve enabled with destructive tool capability ({', '.join(matched_tools[:5])})",
                    "tools": matched_tools,
                    "line": line,
                }
            )

    return (unbounded, auto_approve)


def _find_pii_pipeline_risks(text: str, *, suffix: str) -> dict[str, Any] | None:
    if suffix not in {".py", ".ts", ".tsx", ".js", ".mjs", ".yaml", ".yml"}:
        return None
    low = text.lower()
    if _REDACTION_RE.search(low):
        return None
    has_ingest = any(tok in low for tok in _LLM_INGEST_TOKENS)
    if not has_ingest:
        return None
    fields = sorted({m.group(1).lower() for m in _PII_FIELD_RE.finditer(text)})
    if len(fields) < 2:
        return None
    line = next(
        (i for i, ln in enumerate(text.splitlines(), start=1) if _PII_FIELD_RE.search(ln)),
        1,
    )
    return {
        "pii_fields": fields[:8],
        "has_redaction": False,
        "line": line,
    }


def _check_crewai_yaml(path: Path, text: str) -> bool:
    name = path.name.lower()
    if name in {"crew.yaml", "crew.yml"}:
        return True
    try:
        loaded = yaml.safe_load(text)
    except Exception:
        return False
    return isinstance(loaded, dict) and any(k in loaded for k in ("agents", "tasks", "system_prompt", "tools"))


class PromptAuditParser(BaseParser):
    """Supplemental parser auditing system prompts, agent guardrails, and PII pipelines."""

    def can_parse(self, path: Path) -> bool:
        if any(part in _SKIP_DIR_PARTS for part in path.parts):
            return False
        if _is_standalone_prompt_file(path):
            return True
        return path.suffix.lower() in {".py", ".ts", ".tsx", ".js", ".mjs", ".yaml", ".yml", ".json"}

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        if not path.is_file():
            return []
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        if not text.strip():
            return []

        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        suffix = path.suffix.lower()
        is_standalone = _is_standalone_prompt_file(path)
        is_agent_cfg = path.name.lower() in {
            "crew.yaml",
            "crew.yml",
            "langgraph.json",
            "claude_desktop_config.json",
            "mcp.json",
        } or (path.name.lower().startswith("autogen") and suffix == ".json")
        if is_standalone and suffix in {".yaml", ".yml"} and not is_agent_cfg:
            is_agent_cfg = _check_crewai_yaml(path, text)

        nodes: list[ResourceNode] = []

        # 1. Prompt template checks
        if is_standalone or _has_prompt_marker(text):
            untrusted = _find_untrusted_interpolations(text) if (is_standalone or _has_prompt_marker(text)) else []
            leaks = _find_prompt_leaks(text) if (is_standalone or _has_prompt_marker(text)) else []
            if is_standalone or untrusted or leaks:
                addr = f"prompt_template.{path.stem}"
                nodes.append(
                    ResourceNode(
                        id=f"{scope}::{addr}",
                        address=addr,
                        resource_type="prompt_template",
                        name=path.name,
                        provider=CloudProvider.AGENTIC,
                        source=ResourceSource.PROMPT_AUDIT,
                        attributes={
                            "untrusted_interpolations": untrusted,
                            "prompt_leaks": leaks,
                            "is_standalone": is_standalone,
                        },
                        location=FileLocation(
                            file_path=rel_path,
                            start_line=1,
                            end_line=max(1, text.count("\n") + 1),
                        ),
                        metadata={"scope": scope},
                    )
                )

        # 2. Agent loop / auto-approve guardrail checks
        # For JSON manifests like langgraph/autogen/claude_desktop/cursor mcp, verify valid JSON first.
        json_ok = True
        if suffix == ".json" and is_agent_cfg:
            try:
                loaded_j = json.loads(text)
                json_ok = isinstance(loaded_j, dict)
            except json.JSONDecodeError:
                json_ok = False
        if json_ok and (is_agent_cfg or suffix in {".py", ".ts", ".tsx", ".js", ".mjs"}):
            unbounded, auto_approve = _find_agent_guardrail_issues(text, is_agent_file=is_agent_cfg)
            if unbounded or auto_approve:
                addr = f"agent_config.{path.stem}"
                nodes.append(
                    ResourceNode(
                        id=f"{scope}::{addr}",
                        address=addr,
                        resource_type="agent_config",
                        name=path.name,
                        provider=CloudProvider.AGENTIC,
                        source=ResourceSource.PROMPT_AUDIT,
                        attributes={
                            "unbounded_loops": unbounded,
                            "auto_approve_destructive": auto_approve,
                        },
                        location=FileLocation(
                            file_path=rel_path,
                            start_line=1,
                            end_line=max(1, text.count("\n") + 1),
                        ),
                        metadata={"scope": scope},
                    )
                )

        # 3. PII RAG/training ingestion pipeline checks
        # Avoid flagging Infera's own parser source or test files.
        pii_risk = _find_pii_pipeline_risks(text, suffix=suffix)
        if pii_risk is not None:
            addr = f"data_pipeline.{path.stem}"
            nodes.append(
                ResourceNode(
                    id=f"{scope}::{addr}",
                    address=addr,
                    resource_type="data_pipeline",
                    name=path.name,
                    provider=CloudProvider.MULTI,
                    source=ResourceSource.DATA_PIPELINE,
                    attributes=pii_risk,
                    location=FileLocation(
                        file_path=rel_path,
                        start_line=int(pii_risk["line"]),
                        end_line=int(pii_risk["line"]),
                    ),
                    metadata={"scope": scope},
                )
            )

        return nodes
