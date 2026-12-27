"""Docker Compose YAML parser for LLM runtimes and vector database services."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import (
    BaseParser,
    load_yaml_documents_with_lines,
    make_scope,
    to_posix_relpath,
)


def _normalize_environment(raw_env: Any) -> dict[str, str]:
    env: dict[str, str] = {}
    if isinstance(raw_env, dict):
        for key, value in raw_env.items():
            env[str(key)] = "" if value is None else str(value)
    elif isinstance(raw_env, list):
        for entry in raw_env:
            if not isinstance(entry, str):
                continue
            if "=" in entry:
                key, value = entry.split("=", 1)
                env[key.strip()] = value.strip()
            else:
                env[entry.strip()] = ""
    return env


def _normalize_port_entry(raw_port: Any) -> dict[str, Any]:
    if isinstance(raw_port, dict):
        return {
            "host_ip": str(raw_port.get("host_ip") or "0.0.0.0"),
            "host_port": str(raw_port.get("published") or ""),
            "container_port": str(raw_port.get("target") or ""),
            "protocol": str(raw_port.get("protocol") or "tcp"),
            "raw": str(raw_port),
        }
    text = str(raw_port).strip()
    protocol = "tcp"
    body = text
    if "/" in body:
        body, protocol = body.rsplit("/", 1)
    parts = body.split(":")
    if len(parts) == 3:
        host_ip, host_port, container_port = parts
    elif len(parts) == 2:
        host_ip, host_port, container_port = "0.0.0.0", parts[0], parts[1]
    else:
        host_ip, host_port, container_port = "0.0.0.0", "", parts[0]
    return {
        "host_ip": host_ip or "0.0.0.0",
        "host_port": host_port,
        "container_port": container_port,
        "protocol": protocol,
        "raw": text,
    }


def _normalize_command(raw_cmd: Any) -> list[str]:
    if isinstance(raw_cmd, list):
        return [str(item) for item in raw_cmd]
    if isinstance(raw_cmd, str):
        return raw_cmd.split()
    return []


def _extract_depends_on(raw_depends: Any) -> list[str]:
    deps: list[str] = []
    if isinstance(raw_depends, list):
        for item in raw_depends:
            if isinstance(item, str) and item not in deps:
                deps.append(item)
    elif isinstance(raw_depends, dict):
        for key in raw_depends:
            name = str(key)
            if name not in deps:
                deps.append(name)
    return deps


def _extract_links(raw_links: Any) -> list[str]:
    links: list[str] = []
    if isinstance(raw_links, list):
        for item in raw_links:
            if isinstance(item, str):
                target = item.split(":", 1)[0].strip()
                if target and target not in links:
                    links.append(target)
    return links


class DockerComposeParser(BaseParser):
    """Parses Docker Compose YAML files into normalized service ResourceNodes."""

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() not in {".yaml", ".yml"}:
            return False
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            docs = load_yaml_documents_with_lines(text)
        except Exception:
            return False
        for doc, _, _, _ in docs:
            if (
                isinstance(doc, dict)
                and "services" in doc
                and isinstance(doc["services"], dict)
                and not ("apiVersion" in doc and "kind" in doc)
            ):
                return True
        return False

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        text = path.read_text(encoding="utf-8")
        docs = load_yaml_documents_with_lines(text)

        nodes: list[ResourceNode] = []
        for doc, doc_start, doc_end, key_lines in docs:
            if not isinstance(doc, dict):
                continue
            if "apiVersion" in doc and "kind" in doc:
                continue
            services = doc.get("services")
            if not isinstance(services, dict):
                continue

            for raw_name, raw_cfg in services.items():
                svc_name = str(raw_name)
                cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
                env = _normalize_environment(cfg.get("environment"))
                raw_ports = cfg.get("ports")
                ports = [
                    _normalize_port_entry(p)
                    for p in (raw_ports if isinstance(raw_ports, list) else [])
                ]
                deps = _extract_depends_on(cfg.get("depends_on"))
                links = _extract_links(cfg.get("links"))
                references = [f"service/{target}" for target in dict.fromkeys([*deps, *links])]

                raw_volumes = cfg.get("volumes")
                volumes = [
                    str(v)
                    for v in (raw_volumes if isinstance(raw_volumes, list) else [])
                ]
                start_line = key_lines.get(f"services.{svc_name}", doc_start)
                end_line = key_lines.get(f"services.{svc_name}.__end__", doc_end)
                address = f"service/{svc_name}"

                normalized_attrs: dict[str, Any] = {
                    **cfg,
                    "image": str(cfg.get("image", "")),
                    "command": _normalize_command(cfg.get("command")),
                    "environment": env,
                    "ports": ports,
                    "depends_on": deps,
                    "links": links,
                    "volumes": volumes,
                    "privileged": bool(cfg.get("privileged", False)),
                    "user": str(cfg.get("user", "")),
                    "network_mode": str(cfg.get("network_mode", "")),
                }

                nodes.append(
                    ResourceNode(
                        id=f"{scope}::{address}",
                        address=address,
                        resource_type="docker_compose_service",
                        name=svc_name,
                        provider=CloudProvider.DOCKER,
                        source=ResourceSource.DOCKER_COMPOSE,
                        attributes=normalized_attrs,
                        references=references,
                        location=FileLocation(
                            file_path=rel_path,
                            start_line=start_line,
                            end_line=max(start_line, end_line),
                        ),
                        metadata={
                            "scope": scope,
                            "image": normalized_attrs["image"],
                        },
                    )
                )

        return nodes
