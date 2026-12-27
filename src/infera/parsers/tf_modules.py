"""Local Terraform module traversal with caller-input propagation and cycle detection."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import hcl2

from infera.models.resource import ResourceNode
from infera.parsers.base import to_posix_relpath
from infera.parsers.hcl_normalizer import normalize_hcl_attributes, unquote_hcl_string
from infera.parsers.tf_resolver import TerraformContext, TerraformResolver

_RESERVED_MODULE_KEYS = frozenset(
    {"source", "version", "count", "for_each", "providers", "depends_on"}
)


def extract_local_modules(
    content: str,
    current_dir: Path,
    caller_ctx: TerraformContext,
    resolver: TerraformResolver,
    *,
    parsed: dict[str, Any] | None = None,
) -> list[tuple[str, Path, dict[str, Any]]]:
    """Return list of (module_name, resolved_dir, resolved_inputs) for local `./`/`../` modules."""
    if parsed is None:
        try:
            loaded = hcl2.loads(content)
        except Exception:
            return []
        if not isinstance(loaded, dict):
            return []
        parsed = loaded

    found: list[tuple[str, Path, dict[str, Any]]] = []
    for mod_entry in parsed.get("module", []):
        if not isinstance(mod_entry, dict):
            continue
        for raw_name, raw_body in mod_entry.items():
            if not isinstance(raw_body, dict):
                continue
            mod_name = unquote_hcl_string(str(raw_name))
            norm_body = normalize_hcl_attributes(raw_body)
            source = str(norm_body.get("source") or "").strip()
            if not source.startswith(("./", "../")):
                continue
            target_dir = (current_dir / source).resolve()
            if not target_dir.is_dir():
                continue
            caller_inputs: dict[str, Any] = {}
            for k, v in norm_body.items():
                if k in _RESERVED_MODULE_KEYS:
                    continue
                caller_inputs[k] = resolver.resolve_value(v, caller_ctx)
            found.append((mod_name, target_dir, caller_inputs))
    return found


def prefix_module_nodes(
    nodes: list[ResourceNode],
    module_prefix: str,
    parent_scope: str,
) -> list[ResourceNode]:
    """Re-address child module nodes under `module.<name>.*` for graph correlation."""
    prefixed: list[ResourceNode] = []
    addr_map: dict[str, str] = {}
    for node in nodes:
        new_addr = f"{module_prefix}.{node.address}"
        addr_map[node.address] = new_addr

    for node in nodes:
        new_addr = addr_map[node.address]
        new_refs = [addr_map.get(r, r) for r in node.references]
        prefixed.append(
            node.model_copy(
                update={
                    "id": f"{parent_scope}::{new_addr}",
                    "address": new_addr,
                    "references": new_refs,
                    "metadata": {
                        **node.metadata,
                        "scope": parent_scope,
                        "module_prefix": module_prefix,
                    },
                }
            )
        )
    return prefixed


def resolve_local_module_dir_safe(
    target_dir: Path,
    visited: set[Path],
) -> bool:
    """Return True if `target_dir` has not been visited yet (cycle protection)."""
    return target_dir.resolve() not in visited


def module_file_scope(tf_file: Path, root_dir: Path | None) -> str:
    return to_posix_relpath(tf_file, root_dir)
