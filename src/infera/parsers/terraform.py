"""Terraform HCL2 (.tf) and Terraform Plan JSON (.json) parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import hcl2

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import (
    BaseParser,
    make_scope,
    resolve_hcl_block_lines,
    to_posix_relpath,
)
from infera.parsers.hcl_normalizer import (
    extract_terraform_references,
    normalize_hcl_attributes,
    unquote_hcl_string,
)
from infera.parsers.tf_modules import (
    extract_local_modules,
    prefix_module_nodes,
    resolve_local_module_dir_safe,
)
from infera.parsers.tf_resolver import TerraformContext, TerraformResolver


def _infer_provider(resource_type: str) -> CloudProvider:
    clean = resource_type.removeprefix("data.")
    if clean.startswith("aws_"):
        return CloudProvider.AWS
    if clean.startswith("google_"):
        return CloudProvider.GCP
    if clean.startswith("azurerm_") or clean.startswith("azuread_"):
        return CloudProvider.AZURE
    if clean.startswith("kubernetes_"):
        return CloudProvider.KUBERNETES
    return CloudProvider.MULTI


def is_terraform_plan_json(data: Any) -> bool:
    """Return True if a parsed JSON payload matches Terraform Plan JSON structure."""
    if not isinstance(data, dict):
        return False
    if "planned_values" in data and isinstance(data["planned_values"], dict):
        return True
    return "terraform_version" in data and "configuration" in data


class TerraformParser(BaseParser):
    """Parses `.tf` HCL2 files and Terraform Plan `.json` outputs."""

    def __init__(self, var_files: list[Path] | None = None) -> None:
        self.resolver = TerraformResolver(var_files=var_files)
        self._module_cache: dict[tuple[Path, str], list[ResourceNode]] = {}

    def can_parse(self, path: Path) -> bool:
        suffix = path.suffix.lower()
        if suffix == ".tf":
            return True
        if suffix == ".json":
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
                data = json.loads(content)
            except (OSError, json.JSONDecodeError):
                return False
            return is_terraform_plan_json(data)
        return False

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        content = path.read_text(encoding="utf-8")

        if path.suffix.lower() == ".json":
            return self._parse_plan_json(content, rel_path, scope)
        module_dir = path.resolve().parent
        ctx = self.resolver.build_context(module_dir)
        parsed_hcl = self.resolver.parse_hcl_cached(path, content=content)
        if parsed_hcl is None:
            return []
        nodes = self._parse_hcl(content, rel_path, scope, ctx=ctx, parsed=parsed_hcl)

        # Follow local Terraform modules with cycle protection and depth bound.
        visited: set[Path] = {module_dir}
        for mod_name, target_dir, caller_inputs in extract_local_modules(
            content, module_dir, ctx, self.resolver, parsed=parsed_hcl
        ):
            if not resolve_local_module_dir_safe(target_dir, visited):
                continue
            child_nodes = self._parse_local_module(
                target_dir,
                caller_inputs=caller_inputs,
                root_dir=root_dir,
                visited=visited,
                depth=1,
            )
            nodes.extend(prefix_module_nodes(child_nodes, f"module.{mod_name}", scope))
        return nodes

    def _parse_local_module(
        self,
        module_dir: Path,
        *,
        caller_inputs: dict[str, Any],
        root_dir: Path | None,
        visited: set[Path],
        depth: int = 1,
    ) -> list[ResourceNode]:
        if depth > 3:
            return []
        resolved_dir = module_dir.resolve()
        if resolved_dir in visited:
            return []
        # Memoize repeated module expansions (e.g., examples/* calling source = "../..").
        cache_key = (resolved_dir, json.dumps(caller_inputs, sort_keys=True, default=str))
        if cache_key in self._module_cache:
            return self._module_cache[cache_key]
        visited = {*visited, resolved_dir}

        base_ctx = self.resolver.build_context(resolved_dir, var_files=[])
        merged_vars = {**base_ctx.variables, **caller_inputs}
        mod_ctx = base_ctx.model_copy(update={"variables": merged_vars, "locals_map": {}})
        # Re-resolve child locals using caller-supplied inputs.
        for _ in range(6):
            changed = False
            for lname, raw_val in mod_ctx.raw_locals.items():
                resolved = self.resolver.resolve_value(raw_val, mod_ctx)
                if mod_ctx.locals_map.get(lname) != resolved:
                    mod_ctx.locals_map[lname] = resolved
                    changed = True
            if not changed:
                break

        nodes: list[ResourceNode] = []
        for tf_file in sorted(resolved_dir.glob("*.tf")):
            if not tf_file.is_file():
                continue
            try:
                content = tf_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            parsed_hcl = self.resolver.parse_hcl_cached(tf_file, content=content)
            if parsed_hcl is None:
                continue
            rel_path = to_posix_relpath(tf_file, root_dir)
            scope = make_scope(rel_path)
            nodes.extend(self._parse_hcl(content, rel_path, scope, ctx=mod_ctx, parsed=parsed_hcl))
            for sub_name, sub_dir, sub_inputs in extract_local_modules(
                content, resolved_dir, mod_ctx, self.resolver, parsed=parsed_hcl
            ):
                if not resolve_local_module_dir_safe(sub_dir, visited):
                    continue
                sub_nodes = self._parse_local_module(
                    sub_dir,
                    caller_inputs=sub_inputs,
                    root_dir=root_dir,
                    visited=visited,
                    depth=depth + 1,
                )
                nodes.extend(prefix_module_nodes(sub_nodes, f"module.{sub_name}", scope))
        self._module_cache[cache_key] = nodes
        return nodes

    def _parse_hcl(
        self,
        content: str,
        rel_path: str,
        scope: str,
        *,
        ctx: TerraformContext | None = None,
        parsed: dict[str, Any] | None = None,
    ) -> list[ResourceNode]:
        if parsed is None:
            parsed = hcl2.loads(content)
        nodes: list[ResourceNode] = []

        for resource_entry in parsed.get("resource", []):
            if not isinstance(resource_entry, dict):
                continue
            for raw_resource_type, instances in resource_entry.items():
                if not isinstance(instances, dict):
                    continue
                resource_type = unquote_hcl_string(str(raw_resource_type))
                for raw_name, raw_attrs in instances.items():
                    if not isinstance(raw_attrs, dict):
                        continue
                    name = unquote_hcl_string(str(raw_name))
                    attrs = normalize_hcl_attributes(raw_attrs)
                    refs = extract_terraform_references(raw_attrs)
                    if ctx is not None:
                        attrs = self.resolver.resolve_value(attrs, ctx)
                        for extra_ref in extract_terraform_references(attrs):
                            if extra_ref not in refs:
                                refs.append(extra_ref)
                    start_line, end_line = resolve_hcl_block_lines(
                        content, "resource", resource_type, name
                    )
                    address = f"{resource_type}.{name}"
                    nodes.append(
                        ResourceNode(
                            id=f"{scope}::{address}",
                            address=address,
                            resource_type=resource_type,
                            name=name,
                            provider=_infer_provider(resource_type),
                            source=ResourceSource.TERRAFORM,
                            attributes=attrs,
                            references=refs,
                            location=FileLocation(
                                file_path=rel_path,
                                start_line=start_line,
                                end_line=end_line,
                            ),
                            metadata={"scope": scope, "block_kind": "resource"},
                        )
                    )

        for data_entry in parsed.get("data", []):
            if not isinstance(data_entry, dict):
                continue
            for raw_data_type, instances in data_entry.items():
                if not isinstance(instances, dict):
                    continue
                data_type = unquote_hcl_string(str(raw_data_type))
                for raw_name, raw_attrs in instances.items():
                    if not isinstance(raw_attrs, dict):
                        continue
                    name = unquote_hcl_string(str(raw_name))
                    attrs = normalize_hcl_attributes(raw_attrs)
                    refs = extract_terraform_references(raw_attrs)
                    if ctx is not None:
                        attrs = self.resolver.resolve_value(attrs, ctx)
                        for extra_ref in extract_terraform_references(attrs):
                            if extra_ref not in refs:
                                refs.append(extra_ref)
                    start_line, end_line = resolve_hcl_block_lines(
                        content, "data", data_type, name
                    )
                    full_type = f"data.{data_type}"
                    address = f"{full_type}.{name}"
                    nodes.append(
                        ResourceNode(
                            id=f"{scope}::{address}",
                            address=address,
                            resource_type=full_type,
                            name=name,
                            provider=_infer_provider(full_type),
                            source=ResourceSource.TERRAFORM,
                            attributes=attrs,
                            references=refs,
                            location=FileLocation(
                                file_path=rel_path,
                                start_line=start_line,
                                end_line=end_line,
                            ),
                            metadata={"scope": scope, "block_kind": "data"},
                        )
                    )

        # Parse `terraform { backend "<type>" { ... } }` blocks for INF-STF-002.
        for tf_block in parsed.get("terraform", []):
            if not isinstance(tf_block, dict):
                continue
            for backend_entry in tf_block.get("backend", []):
                if not isinstance(backend_entry, dict):
                    continue
                for raw_btype, raw_attrs in backend_entry.items():
                    if not isinstance(raw_attrs, dict):
                        continue
                    btype = unquote_hcl_string(str(raw_btype))
                    attrs = normalize_hcl_attributes(raw_attrs)
                    if ctx is not None:
                        attrs = self.resolver.resolve_value(attrs, ctx)
                    attrs["backend_type"] = btype
                    start_line, end_line = resolve_hcl_block_lines(
                        content, "backend", btype, ""
                    )
                    # Locate exact backend line cleanly.
                    for idx, line in enumerate(content.splitlines(), start=1):
                        if "backend" in line and f'"{btype}"' in line:
                            start_line = idx
                            end_line = max(idx, end_line)
                            break
                    address = f"terraform_backend.{btype}"
                    nodes.append(
                        ResourceNode(
                            id=f"{scope}::{address}",
                            address=address,
                            resource_type="terraform_backend",
                            name=btype,
                            provider=CloudProvider.MULTI,
                            source=ResourceSource.TERRAFORM,
                            attributes=attrs,
                            references=extract_terraform_references(raw_attrs),
                            location=FileLocation(
                                file_path=rel_path,
                                start_line=start_line,
                                end_line=end_line,
                            ),
                            metadata={"scope": scope, "block_kind": "backend"},
                        )
                    )

        return nodes

    def _parse_plan_json(
        self,
        content: str,
        rel_path: str,
        scope: str,
    ) -> list[ResourceNode]:
        data = json.loads(content)
        if not isinstance(data, dict):
            return []

        config_refs = _collect_plan_config_references(data.get("configuration", {}))
        planned_values = data.get("planned_values", {})
        root_module = (
            planned_values.get("root_module", {})
            if isinstance(planned_values, dict)
            else {}
        )

        nodes: list[ResourceNode] = []
        self._walk_plan_module(root_module, config_refs, rel_path, scope, nodes)
        return nodes

    def _walk_plan_module(
        self,
        module: Any,
        config_refs: dict[str, list[str]],
        rel_path: str,
        scope: str,
        nodes: list[ResourceNode],
    ) -> None:
        if not isinstance(module, dict):
            return
        for res in module.get("resources", []):
            if not isinstance(res, dict):
                continue
            address = str(res.get("address", ""))
            raw_type = str(res.get("type", ""))
            mode = str(res.get("mode", "managed"))
            name = str(res.get("name", address))
            if not address or not raw_type:
                continue

            resource_type = f"data.{raw_type}" if mode == "data" else raw_type
            raw_values = res.get("values")
            attrs = (
                normalize_hcl_attributes(raw_values)
                if isinstance(raw_values, dict)
                else {}
            )
            refs = list(config_refs.get(address, []))
            for extracted in extract_terraform_references(attrs):
                if extracted not in refs:
                    refs.append(extracted)

            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type=resource_type,
                    name=name,
                    provider=_infer_provider(resource_type),
                    source=ResourceSource.TERRAFORM_PLAN,
                    attributes=attrs,
                    references=refs,
                    location=FileLocation(file_path=rel_path, start_line=1, end_line=1),
                    metadata={
                        "scope": scope,
                        "block_kind": "data" if mode == "data" else "resource",
                        "plan_mode": mode,
                    },
                )
            )

        for child in module.get("child_modules", []):
            self._walk_plan_module(child, config_refs, rel_path, scope, nodes)


def _collect_plan_config_references(configuration: Any) -> dict[str, list[str]]:
    """Collect explicit Terraform references from plan JSON `configuration` section."""
    ref_map: dict[str, list[str]] = {}
    if not isinstance(configuration, dict):
        return ref_map

    def _walk_config(mod: Any, prefix: str) -> None:
        if not isinstance(mod, dict):
            return
        for res in mod.get("resources", []):
            if not isinstance(res, dict):
                continue
            raw_addr = str(res.get("address", ""))
            full_addr = f"{prefix}{raw_addr}" if prefix else raw_addr
            refs: list[str] = []
            expressions = res.get("expressions", {})
            _extract_expr_refs(expressions, refs)
            if refs:
                ref_map[full_addr] = refs
        module_calls = mod.get("module_calls", {})
        if isinstance(module_calls, dict):
            for call_name, call_body in module_calls.items():
                if isinstance(call_body, dict) and isinstance(
                    call_body.get("module"), dict
                ):
                    _walk_config(call_body["module"], f"{prefix}module.{call_name}.")

    _walk_config(configuration.get("root_module", {}), "")
    return ref_map


def _extract_expr_refs(obj: Any, refs: list[str]) -> None:
    if isinstance(obj, dict):
        raw_refs = obj.get("references")
        if isinstance(raw_refs, list):
            for item in raw_refs:
                if isinstance(item, str):
                    for extracted in extract_terraform_references(item):
                        if extracted not in refs:
                            refs.append(extracted)
        for key, value in obj.items():
            if key != "references":
                _extract_expr_refs(value, refs)
    elif isinstance(obj, list):
        for item in obj:
            _extract_expr_refs(item, refs)
