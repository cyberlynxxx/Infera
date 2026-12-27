"""Offline AI model supply-chain & artifact parser (tokenizers, deps, pickle weights)."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_SSTI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("dunder __class__ traversal", re.compile(r"__class__")),
    ("dunder __mro__ traversal", re.compile(r"__mro__")),
    ("dunder __subclasses__ traversal", re.compile(r"__subclasses__")),
    ("dunder __globals__ access", re.compile(r"__globals__")),
    ("dunder __builtins__ access", re.compile(r"__builtins__")),
    ("Jinja2 cycler gadget", re.compile(r"\bcycler\b")),
    ("Jinja2 lipsum gadget", re.compile(r"\blipsum\b")),
    ("os.popen execution", re.compile(r"os\.popen")),
    ("dynamic import call", re.compile(r"__import__|\bimport\s+os\b")),
]

_AI_PY_DEPS = frozenset(
    {
        "openai",
        "anthropic",
        "google-genai",
        "google-generativeai",
        "langchain",
        "langchain-community",
        "langchain-experimental",
        "langchain-core",
        "langchain-openai",
        "crewai",
        "pyautogen",
        "transformers",
        "torch",
        "vllm",
        "litellm",
        "mcp",
        "qdrant-client",
        "chromadb",
        "pymilvus",
        "weaviate-client",
        "diffusers",
        "huggingface-hub",
        "datasets",
        "ollama",
    }
)

_AI_JS_DEPS = frozenset(
    {
        "openai",
        "@anthropic-ai/sdk",
        "@modelcontextprotocol/sdk",
        "ai",
        "@qdrant/js-client-rest",
        "chromadb",
        "weaviate-ts-client",
        "ollama",
        "langchain",
    }
)

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(.*?)\s*$")
_WEIGHT_REF_RE = re.compile(r"""['"]([A-Za-z0-9_./-]+\.(?:pt|pth|bin|pkl|ckpt))['"]""")
_EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


def _find_ssti_hits(text: str) -> list[str]:
    return [label for label, pat in _SSTI_PATTERNS if pat.search(text)]


def _is_floating_py_spec(spec: str) -> bool:
    s = spec.split(";", 1)[0].strip()
    if not s:
        return True
    return not (s.startswith("==") and "*" not in s)


def _is_floating_js_spec(spec: str) -> bool:
    s = spec.strip()
    if not s or s.lower() in {"*", "latest", "next", "canary"}:
        return True
    if s.startswith(("^", "~", ">", "<")):
        return True
    return _EXACT_SEMVER_RE.match(s) is None


class ModelSupplyChainParser(BaseParser):
    """Parses tokenizer configs, Jinja templates, AI manifests, and legacy weight references."""

    def can_parse(self, path: Path) -> bool:
        name = path.name.lower()
        if name == "tokenizer_config.json" or name.endswith(".jinja"):
            return True
        if name.startswith("requirements") and path.suffix.lower() == ".txt":
            return True
        if name in {"pyproject.toml", "package.json"}:
            return True
        return path.suffix.lower() in {".pt", ".pth", ".pkl", ".ckpt"}

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        name = path.name.lower()

        if name == "tokenizer_config.json" or name.endswith(".jinja"):
            return self._parse_tokenizer_or_jinja(path, rel_path, scope)
        if name.startswith("requirements") and path.suffix.lower() == ".txt":
            return self._parse_requirements(path, rel_path, scope)
        if name == "pyproject.toml":
            return self._parse_pyproject(path, rel_path, scope)
        if name == "package.json":
            return self._parse_package_json(path, rel_path, scope)
        if path.suffix.lower() in {".pt", ".pth", ".pkl", ".ckpt"}:
            return [
                ResourceNode(
                    id=f"{scope}::model_weight_artifact.{path.stem}",
                    address=f"model_weight_artifact.{path.stem}",
                    resource_type="model_weight_artifact",
                    name=path.name,
                    provider=CloudProvider.MULTI,
                    source=ResourceSource.MODEL_ARTIFACT,
                    attributes={"weights": [path.name], "has_safetensors": False},
                    references=[],
                    location=FileLocation(file_path=rel_path, start_line=1, end_line=1),
                    metadata={"scope": scope},
                )
            ]
        return []

    def _parse_tokenizer_or_jinja(self, path: Path, rel_path: str, scope: str) -> list[ResourceNode]:
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        template_text = raw
        if path.suffix.lower() == ".json":
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    ct = data.get("chat_template")
                    if isinstance(ct, str):
                        template_text = ct
                    elif isinstance(ct, list):
                        template_text = "\n".join(str(x) for x in ct)
                    else:
                        template_text = ""
            except json.JSONDecodeError:
                return []
        hits = _find_ssti_hits(template_text)
        total_lines = max(1, raw.count("\n") + 1)
        addr = f"model_artifact_config.{path.stem}"
        return [
            ResourceNode(
                id=f"{scope}::{addr}",
                address=addr,
                resource_type="model_artifact_config",
                name=path.name,
                provider=CloudProvider.MULTI,
                source=ResourceSource.MODEL_ARTIFACT,
                attributes={"ssti_hits": hits, "has_chat_template": bool(template_text.strip())},
                references=[],
                location=FileLocation(file_path=rel_path, start_line=1, end_line=total_lines),
                metadata={"scope": scope},
            )
        ]

    def _parse_requirements(self, path: Path, rel_path: str, scope: str) -> list[ResourceNode]:
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        ai_deps: list[dict[str, Any]] = []
        for idx, line in enumerate(raw.splitlines(), start=1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            m = _REQ_LINE_RE.match(stripped)
            if not m:
                continue
            pkg = m.group(1).lower().replace("_", "-")
            spec = m.group(2).strip()
            if pkg in _AI_PY_DEPS:
                ai_deps.append(
                    {
                        "name": pkg,
                        "spec": spec,
                        "line": idx,
                        "unpinned": _is_floating_py_spec(spec),
                    }
                )
        if not ai_deps:
            return []
        addr = f"ai_dependency_manifest.{path.stem}"
        return [
            ResourceNode(
                id=f"{scope}::{addr}",
                address=addr,
                resource_type="ai_dependency_manifest",
                name=path.name,
                provider=CloudProvider.PYTHON,
                source=ResourceSource.MODEL_ARTIFACT,
                attributes={"ecosystem": "python", "dependencies": ai_deps},
                references=[],
                location=FileLocation(file_path=rel_path, start_line=1, end_line=max(1, raw.count("\n") + 1)),
                metadata={"scope": scope},
            )
        ]

    def _parse_pyproject(self, path: Path, rel_path: str, scope: str) -> list[ResourceNode]:
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
            data = tomllib.loads(raw)
        except (OSError, tomllib.TOMLDecodeError):
            return []
        deps = data.get("project", {}).get("dependencies", [])
        if not isinstance(deps, list):
            return []
        ai_deps: list[dict[str, Any]] = []
        for entry in deps:
            if not isinstance(entry, str):
                continue
            m = _REQ_LINE_RE.match(entry)
            if not m:
                continue
            pkg = m.group(1).lower().replace("_", "-")
            spec = m.group(2).strip()
            if pkg in _AI_PY_DEPS:
                ai_deps.append(
                    {
                        "name": pkg,
                        "spec": spec,
                        "line": 1,
                        "unpinned": _is_floating_py_spec(spec),
                    }
                )
        if not ai_deps:
            return []
        addr = "ai_dependency_manifest.pyproject"
        return [
            ResourceNode(
                id=f"{scope}::{addr}",
                address=addr,
                resource_type="ai_dependency_manifest",
                name=path.name,
                provider=CloudProvider.PYTHON,
                source=ResourceSource.MODEL_ARTIFACT,
                attributes={"ecosystem": "python", "dependencies": ai_deps},
                references=[],
                location=FileLocation(file_path=rel_path, start_line=1, end_line=max(1, raw.count("\n") + 1)),
                metadata={"scope": scope},
            )
        ]

    def _parse_package_json(self, path: Path, rel_path: str, scope: str) -> list[ResourceNode]:
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return []
        if not isinstance(data, dict):
            return []
        merged: dict[str, Any] = {}
        for section in ("dependencies", "devDependencies"):
            sec = data.get(section)
            if isinstance(sec, dict):
                merged.update(sec)
        ai_deps: list[dict[str, Any]] = []
        for pkg, spec in merged.items():
            pkg_low = str(pkg).lower()
            if pkg_low in _AI_JS_DEPS or pkg_low.startswith(("@langchain/", "@ai-sdk/")):
                spec_str = str(spec)
                ai_deps.append(
                    {
                        "name": pkg_low,
                        "spec": spec_str,
                        "line": 1,
                        "unpinned": _is_floating_js_spec(spec_str),
                    }
                )
        if not ai_deps:
            return []
        addr = "ai_dependency_manifest.package_json"
        return [
            ResourceNode(
                id=f"{scope}::{addr}",
                address=addr,
                resource_type="ai_dependency_manifest",
                name=path.name,
                provider=CloudProvider.TYPESCRIPT,
                source=ResourceSource.MODEL_ARTIFACT,
                attributes={"ecosystem": "javascript", "dependencies": ai_deps},
                references=[],
                location=FileLocation(file_path=rel_path, start_line=1, end_line=max(1, raw.count("\n") + 1)),
                metadata={"scope": scope},
            )
        ]


def find_legacy_weight_refs(text: str) -> list[str]:
    """Return legacy pickle-based weight filenames referenced in source or config."""
    return sorted(set(_WEIGHT_REF_RE.findall(text)))
