"""Deterministic CycloneDX 1.6 AI-BOM generator for models, SDKs, MCP servers, and data."""

from __future__ import annotations

import io
import re
import tomllib
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich import box
from rich.console import Console
from rich.table import Table

from infera import __version__
from infera.graph.analyzer import is_ai_named, is_llm_runtime, is_vector_db
from infera.models.resource import ResourceNode
from infera.parsers.hcl_normalizer import as_list, as_str

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult

_BOM_NS = uuid.UUID("a3f95d84-7b16-4f63-9c21-6c44e92f10a1")

_AI_PY_PACKAGES = frozenset(
    {
        "openai",
        "anthropic",
        "google-genai",
        "google-generativeai",
        "langchain",
        "langchain-community",
        "langchain-experimental",
        "langchain-openai",
        "langchain-anthropic",
        "langchain-core",
        "crewai",
        "pyautogen",
        "autogen",
        "transformers",
        "torch",
        "vllm",
        "litellm",
        "mcp",
        "qdrant-client",
        "chromadb",
        "pymilvus",
        "weaviate-client",
        "pinecone",
        "pinecone-client",
        "boto3",
        "sagemaker",
        "diffusers",
        "huggingface-hub",
        "datasets",
        "ollama",
    }
)

_MODEL_FLAG_RE = re.compile(r"--model(?:-name)?[= ]+([^\s\"']+)")
_PKG_SPEC_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:[<>=!~]+([^;\s#]+))?")


def _make_ref(kind: str, identifier: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._:/-]+", "-", identifier).strip("-")
    return f"infera:{kind}:{slug}" if slug else f"infera:{kind}:unknown"


def _risk_summary_for_node(
    node: ResourceNode,
    result: ScanResult,
) -> tuple[int, str, list[str]]:
    hits = [f for f in result.active_findings if f.resource_id == node.id or f.resource_address == node.address]
    if not hits:
        return (0, "none", [])
    highest = max(hits, key=lambda f: f.severity.rank).severity
    tags: set[str] = set()
    for f in hits:
        tags.update(f.compliance.owasp_llm)
        tags.update(f.compliance.mitre_atlas)
    return (len(hits), highest.value, sorted(tags))


def _add_component(
    components: dict[str, dict[str, Any]],
    *,
    bom_ref: str,
    comp_type: str,
    name: str,
    version: str = "",
    description: str = "",
    properties: dict[str, str] | None = None,
) -> None:
    if bom_ref in components:
        return
    comp: dict[str, Any] = {
        "type": comp_type,
        "bom-ref": bom_ref,
        "name": name,
    }
    if version:
        comp["version"] = version
    if description:
        comp["description"] = description
    if properties:
        comp["properties"] = [
            {"name": k, "value": v}
            for k, v in sorted(properties.items())
            if v != ""
        ]
    components[bom_ref] = comp


def _extract_models_from_node(node: ResourceNode) -> list[str]:
    models: list[str] = []
    if node.resource_type in {"python_ai_app", "ts_ai_app", "ts_mcp_server"}:
        for m in as_list(node.attributes.get("models")):
            if isinstance(m, str) and m not in models:
                models.append(m)
    elif node.resource_type == "python_model_loader":
        mid = as_str(node.attributes.get("model_id"))
        if mid and mid not in models:
            models.append(mid)
    elif node.resource_type == "azurerm_cognitive_deployment":
        model_block = node.attributes.get("model")
        if isinstance(model_block, dict):
            mname = as_str(model_block.get("name"))
            if mname:
                ver = as_str(model_block.get("version")) or ""
                models.append(f"{mname}:{ver}" if ver else mname)
    elif node.resource_type == "aws_bedrock_custom_model":
        for key in ("base_model_identifier", "custom_model_name"):
            val = as_str(node.attributes.get(key))
            if val and val not in models:
                models.append(val)
    elif node.resource_type == "aws_bedrockagent_agent":
        fm = as_str(node.attributes.get("foundation_model"))
        if fm:
            models.append(fm)
    elif node.resource_type in {"aws_sagemaker_model", "google_vertex_ai_endpoint"}:
        name = as_str(node.attributes.get("name")) or as_str(node.attributes.get("display_name")) or node.name
        if name:
            models.append(name)
    elif node.resource_type == "docker_compose_service":
        cmd = " ".join(str(x) for x in as_list(node.attributes.get("command")))
        for m in _MODEL_FLAG_RE.findall(cmd):
            if m not in models:
                models.append(m)
        env = node.attributes.get("environment", {})
        if isinstance(env, dict):
            for key in ("MODEL_ID", "HF_MODEL_ID", "OLLAMA_MODEL", "MODEL_NAME"):
                val = as_str(env.get(key))
                if val and val not in models:
                    models.append(val)
    elif node.resource_type.startswith("k8s_"):
        for c in node.metadata.get("containers", []):
            if not isinstance(c, dict):
                continue
            args = " ".join([*(str(x) for x in as_list(c.get("command"))), *(str(x) for x in as_list(c.get("args")))])
            for m in _MODEL_FLAG_RE.findall(args):
                if m not in models:
                    models.append(m)
            env = c.get("env", {})
            if isinstance(env, dict):
                for key in ("MODEL_ID", "HF_MODEL_ID", "OLLAMA_MODEL", "MODEL_NAME"):
                    entry = env.get(key)
                    if isinstance(entry, dict) and entry.get("value"):
                        val = str(entry["value"])
                        if val not in models:
                            models.append(val)
    return models


def _scan_manifest_dependencies(target_paths: list[Path]) -> list[tuple[str, str, str]]:
    """Return list of (package_name, version_spec, source_file_posix)."""
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for target in target_paths:
        if not target.exists():
            continue
        root = target if target.is_dir() else target.parent
        # requirements*.txt
        for req in sorted(root.rglob("requirements*.txt")):
            try:
                rel = req.resolve().relative_to(root.resolve()).as_posix()
                for line in req.read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.split("#", 1)[0].strip()
                    if not stripped or stripped.startswith("-"):
                        continue
                    match = _PKG_SPEC_RE.match(stripped)
                    if not match:
                        continue
                    pkg = match.group(1).lower().replace("_", "-")
                    ver = match.group(2) or ""
                    if pkg in _AI_PY_PACKAGES and (pkg, rel) not in seen:
                        seen.add((pkg, rel))
                        found.append((pkg, ver, rel))
            except (OSError, ValueError):
                continue
        # pyproject.toml
        for pp in sorted(root.rglob("pyproject.toml")):
            try:
                rel = pp.resolve().relative_to(root.resolve()).as_posix()
                data = tomllib.loads(pp.read_text(encoding="utf-8", errors="ignore"))
                deps: list[Any] = list(as_list(data.get("project", {}).get("dependencies")))
                for dep in deps:
                    if not isinstance(dep, str):
                        continue
                    match = _PKG_SPEC_RE.match(dep)
                    if not match:
                        continue
                    pkg = match.group(1).lower().replace("_", "-")
                    ver = match.group(2) or ""
                    if pkg in _AI_PY_PACKAGES and (pkg, rel) not in seen:
                        seen.add((pkg, rel))
                        found.append((pkg, ver, rel))
            except (OSError, ValueError, tomllib.TOMLDecodeError):
                continue
    return found


def generate_ai_bom(
    result: ScanResult,
    target_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Generate a deterministic CycloneDX 1.6 AI-BOM JSON structure from a ScanResult."""
    components: dict[str, dict[str, Any]] = {}
    node_to_ref: dict[str, str] = {}

    for node in sorted(result.graph.nodes.values(), key=lambda n: (n.location.file_path, n.address)):
        risk_count, highest_sev, tags = _risk_summary_for_node(node, result)
        base_props = {
            "infera:source_file": f"{node.location.file_path}:{node.location.start_line}",
            "infera:resource_type": node.resource_type,
            "infera:provider": node.provider.value,
            "infera:risk_count": str(risk_count),
            "infera:highest_severity": highest_sev,
            "infera:compliance_tags": ",".join(tags),
        }

        # Extract ML models referenced by this node.
        for model_id in _extract_models_from_node(node):
            m_ref = _make_ref("model", model_id)
            _add_component(
                components,
                bom_ref=m_ref,
                comp_type="machine-learning-model",
                name=model_id,
                description=f"AI model referenced by {node.address}",
                properties={**base_props, "infera:category": "model"},
            )
            node_to_ref.setdefault(node.id, m_ref)

        # Extract AI frameworks/libraries from Python & TS/JS AST.
        if node.resource_type in {"python_ai_app", "ts_ai_app", "ts_mcp_server"}:
            for fw in as_list(node.attributes.get("frameworks")):
                fw_name = str(fw)
                fw_ref = _make_ref("lib", fw_name)
                _add_component(
                    components,
                    bom_ref=fw_ref,
                    comp_type="library",
                    name=fw_name,
                    description=f"AI/ML library imported in {node.resource_type}",
                    properties={
                        "infera:source_file": node.location.file_path,
                        "infera:category": "library",
                    },
                )
            app_ref = _make_ref("app", node.id)
            _add_component(
                components,
                bom_ref=app_ref,
                comp_type="application",
                name=node.name,
                description=f"AI application component ({node.location.file_path})",
                properties={**base_props, "infera:category": node.resource_type},
            )
            node_to_ref[node.id] = app_ref
            continue

        # Supply-chain tokenizer configs, weights, and dependency manifests
        if node.resource_type in {"model_artifact_config", "model_weight_artifact"}:
            m_ref = _make_ref("artifact", node.id)
            _add_component(
                components,
                bom_ref=m_ref,
                comp_type="machine-learning-model",
                name=node.name,
                description=f"Model artifact ({node.resource_type})",
                properties={**base_props, "infera:category": node.resource_type},
            )
            node_to_ref[node.id] = m_ref
            continue

        if node.resource_type == "ai_dependency_manifest":
            for dep in as_list(node.attributes.get("dependencies")):
                if not isinstance(dep, dict):
                    continue
                d_name = str(dep.get("name", ""))
                if not d_name:
                    continue
                d_ref = _make_ref("lib", d_name)
                _add_component(
                    components,
                    bom_ref=d_ref,
                    comp_type="library",
                    name=d_name,
                    version=str(dep.get("spec", "")),
                    description=f"Declared AI dependency in {node.location.file_path}",
                    properties={
                        "infera:source_file": node.location.file_path,
                        "infera:category": "library",
                        "infera:unpinned": "true" if dep.get("unpinned") else "false",
                    },
                )
            continue

        # Vector DBs, datasets, RAG buckets, knowledge bases -> data
        if (
            is_vector_db(node)
            or node.resource_type
            in {
                "aws_bedrockagent_knowledge_base",
                "google_vertex_ai_dataset",
                "google_vertex_ai_featurestore",
                "aws_sagemaker_feature_group",
                "azurerm_search_service",
            }
            or (
                node.resource_type in {"aws_s3_bucket", "google_storage_bucket"}
                and is_ai_named(node.name)
            )
        ):
            d_ref = _make_ref("data", node.id)
            _add_component(
                components,
                bom_ref=d_ref,
                comp_type="data",
                name=node.name,
                description=f"AI data/vector store ({node.resource_type})",
                properties={**base_props, "infera:category": "vector_or_data"},
            )
            node_to_ref[node.id] = d_ref
            continue

        # MCP servers, AI gateways, LLM runtimes, Dockerfiles -> application
        if (
            node.resource_type in {"agentic_mcp_server", "agentic_gateway", "dockerfile_image"}
            or is_llm_runtime(node)
            or node.resource_type
            in {
                "aws_bedrockagent_agent",
                "aws_sagemaker_notebook_instance",
                "google_workbench_instance",
                "azurerm_cognitive_account",
            }
        ):
            a_ref = _make_ref("app", node.id)
            _add_component(
                components,
                bom_ref=a_ref,
                comp_type="application",
                name=node.name,
                description=f"AI infrastructure component ({node.resource_type})",
                properties={**base_props, "infera:category": node.resource_type},
            )
            node_to_ref[node.id] = a_ref

    # Add AI SDK dependencies discovered in requirements*.txt / pyproject.toml
    roots: list[Path] = list(target_paths) if target_paths else []
    if not roots and result.root_dir:
        roots = [Path(result.root_dir)]
    for pkg, ver, rel_src in _scan_manifest_dependencies(roots):
        lib_ref = _make_ref("lib", pkg)
        _add_component(
            components,
            bom_ref=lib_ref,
            comp_type="library",
            name=pkg,
            version=ver,
            description=f"Declared AI dependency in {rel_src}",
            properties={"infera:source_file": rel_src, "infera:category": "library"},
        )

    # Build CycloneDX dependencies list from graph edges.
    dep_map: dict[str, set[str]] = {}
    for edge in result.graph.edges:
        src_ref = node_to_ref.get(edge.source_id)
        tgt_ref = node_to_ref.get(edge.target_id)
        if src_ref and tgt_ref and src_ref != tgt_ref:
            dep_map.setdefault(src_ref, set()).add(tgt_ref)

    dependencies = [
        {"ref": src_ref, "dependsOn": sorted(tgts)}
        for src_ref, tgts in sorted(dep_map.items())
    ]

    serial_uuid = uuid.uuid5(_BOM_NS, f"{result.target_path}:{len(components)}:{result.resource_count}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "infera",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": result.target_path,
                "bom-ref": _make_ref("target", result.target_path),
            },
        },
        "components": sorted(
            components.values(),
            key=lambda c: (str(c["type"]), str(c["name"]).lower(), str(c["bom-ref"])),
        ),
        "dependencies": dependencies,
    }


def _prop_val(comp: dict[str, Any], name: str) -> str:
    for prop in comp.get("properties", []):
        if isinstance(prop, dict) and prop.get("name") == name:
            return str(prop.get("value", ""))
    return ""


def render_bom_terminal(bom: dict[str, Any]) -> str:
    """Render a concise Rich table summary of a CycloneDX 1.6 AI-BOM."""
    buf = io.StringIO()
    console = Console(file=buf, width=120, legacy_windows=True)
    components = bom.get("components", [])
    table = Table(
        title=f"Infera AI-BOM (CycloneDX {bom.get('specVersion', '1.6')}) - {len(components)} components",
        box=box.ASCII,
        show_lines=False,
    )
    table.add_column("Type", width=23)
    table.add_column("Component", overflow="fold")
    table.add_column("Version", width=12)
    table.add_column("Risks", width=7)
    table.add_column("Source", overflow="fold")
    for comp in components:
        risk = _prop_val(comp, "infera:risk_count") or "0"
        highest = _prop_val(comp, "infera:highest_severity")
        risk_cell = f"{risk} ({highest})" if risk != "0" and highest not in {"", "none"} else risk
        table.add_row(
            str(comp.get("type", "")),
            str(comp.get("name", "")),
            str(comp.get("version", "") or "-"),
            risk_cell,
            _prop_val(comp, "infera:source_file") or "-",
        )
    console.print(table)
    return buf.getvalue()


def render_bom_markdown(bom: dict[str, Any]) -> str:
    """Render a CycloneDX 1.6 AI-BOM as a Markdown table."""
    components = bom.get("components", [])
    lines = [
        f"## Infera AI-BOM (CycloneDX {bom.get('specVersion', '1.6')})",
        "",
        f"Total components: **{len(components)}** | Dependencies: **{len(bom.get('dependencies', []))}**",
        "",
        "| Type | Name | Version | Risks | Source |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for comp in components:
        risk = _prop_val(comp, "infera:risk_count") or "0"
        lines.append(
            f"| `{comp.get('type', '')}` | `{comp.get('name', '')}` | "
            f"`{comp.get('version', '-') or '-'}` | {risk} | "
            f"`{_prop_val(comp, 'infera:source_file') or '-'}` |"
        )
    return "\n".join(lines) + "\n"
