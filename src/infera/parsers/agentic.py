"""Agentic AI, MCP Server, and AI Gateway configuration parser."""

from __future__ import annotations

import json
from pathlib import Path

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import (
    BaseParser,
    load_yaml_documents_with_lines,
    make_scope,
    to_posix_relpath,
)


def _is_mcp_json_name(name: str) -> bool:
    lower = name.lower()
    return lower.endswith(".json") and (
        lower == "mcp.json"
        or "mcp" in lower
        or lower == "claude_desktop_config.json"
    )


def _is_agentic_yaml_name(name: str) -> bool:
    lower = name.lower()
    if not lower.endswith((".yaml", ".yml")):
        return False
    return any(
        lower.startswith(prefix)
        for prefix in ("litellm_config", "litellm-config", "dify", "open-webui", "openwebui", "agents")
    )


def _find_key_line(text: str, key: str) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if f'"{key}"' in line or line.strip().startswith(f"{key}:"):
            return idx
    return 1


_GATEWAY_YAML_KEYS = frozenset(
    {
        "model_list",
        "litellm_settings",
        "router_settings",
        "general_settings",
        "gateway",
        "tools",
        "mcp_servers",
        "api_base",
        "rate_limit",
        "rpm_limit",
        "tpm_limit",
        "max_budget",
    }
)


def _is_gateway_doc(file_name: str, doc: dict[object, object]) -> bool:
    """Return True if a YAML dict is an AI gateway/config manifest (not CrewAI personas)."""
    if not file_name.lower().startswith("agents"):
        return True
    keys = {str(k).lower() for k in doc}
    return bool(keys & _GATEWAY_YAML_KEYS)


class AgenticConfigParser(BaseParser):
    """Parses MCP server configs, LiteLLM/OpenWebUI/Dify gateways, and agent tool manifests."""

    def can_parse(self, path: Path) -> bool:
        name = path.name
        is_mcp = _is_mcp_json_name(name)
        is_yaml = _is_agentic_yaml_name(name)
        if not is_mcp and not is_yaml:
            return False
        if not path.is_file():
            return False
        if is_mcp:
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            except (OSError, json.JSONDecodeError):
                return False
            return isinstance(data, dict) and (
                isinstance(data.get("mcpServers"), dict)
                or isinstance(data.get("servers"), dict)
            )
        try:
            docs = load_yaml_documents_with_lines(
                path.read_text(encoding="utf-8", errors="ignore")
            )
        except Exception:
            return False
        return any(isinstance(doc, dict) and _is_gateway_doc(name, doc) for doc, _, _, _ in docs)

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        text = path.read_text(encoding="utf-8", errors="ignore")

        if _is_mcp_json_name(path.name):
            return self._parse_mcp_json(text, rel_path, scope)
        return self._parse_agentic_yaml(text, path.name, rel_path, scope)

    def _parse_mcp_json(self, text: str, rel_path: str, scope: str) -> list[ResourceNode]:
        data = json.loads(text)
        if not isinstance(data, dict):
            return []
        servers = data.get("mcpServers") or data.get("servers") or {}
        if not isinstance(servers, dict):
            return []

        nodes: list[ResourceNode] = []
        for raw_name, raw_cfg in servers.items():
            name = str(raw_name)
            cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
            url = str(cfg.get("url") or cfg.get("sse_url") or "")
            transport = str(
                cfg.get("transport")
                or cfg.get("type")
                or ("http" if url else "stdio")
            ).lower()
            command = str(cfg.get("command") or "")
            args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
            env = {str(k): str(v) for k, v in cfg.get("env", {}).items()} if isinstance(cfg.get("env"), dict) else {}
            headers = {str(k): str(v) for k, v in cfg.get("headers", {}).items()} if isinstance(cfg.get("headers"), dict) else {}
            line = _find_key_line(text, name)
            address = f"mcp_server/{name}"

            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type="agentic_mcp_server",
                    name=name,
                    provider=CloudProvider.AGENTIC,
                    source=ResourceSource.AGENTIC,
                    attributes={
                        **cfg,
                        "url": url,
                        "transport": transport,
                        "command": command,
                        "args": args,
                        "env": env,
                        "headers": headers,
                    },
                    location=FileLocation(file_path=rel_path, start_line=line, end_line=line),
                    metadata={"scope": scope, "transport": transport, "url": url},
                )
            )
        return nodes

    def _parse_agentic_yaml(
        self,
        text: str,
        file_name: str,
        rel_path: str,
        scope: str,
    ) -> list[ResourceNode]:
        docs = load_yaml_documents_with_lines(text)
        nodes: list[ResourceNode] = []
        stem = Path(file_name).stem

        for doc, start_line, end_line, _ in docs:
            if not isinstance(doc, dict):
                continue
            address = f"agentic_gateway/{stem}"
            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type="agentic_gateway",
                    name=stem,
                    provider=CloudProvider.AGENTIC,
                    source=ResourceSource.AGENTIC,
                    attributes=doc,
                    location=FileLocation(file_path=rel_path, start_line=start_line, end_line=end_line),
                    metadata={"scope": scope, "config_file": file_name},
                )
            )

            # Extract nested tool bindings if declared under `tools` or `mcp_servers`.
            raw_tools = doc.get("tools")
            if isinstance(raw_tools, list):
                for idx, tool in enumerate(raw_tools):
                    if not isinstance(tool, dict):
                        continue
                    tname = str(tool.get("name") or f"{stem}_tool_{idx}")
                    taddr = f"agentic_tool/{tname}"
                    nodes.append(
                        ResourceNode(
                            id=f"{scope}::{taddr}",
                            address=taddr,
                            resource_type="agentic_tool_binding",
                            name=tname,
                            provider=CloudProvider.AGENTIC,
                            source=ResourceSource.AGENTIC,
                            attributes=tool,
                            references=[address],
                            location=FileLocation(
                                file_path=rel_path,
                                start_line=_find_key_line(text, tname),
                                end_line=_find_key_line(text, tname),
                            ),
                            metadata={"scope": scope, "gateway": address},
                        )
                    )
        return nodes
