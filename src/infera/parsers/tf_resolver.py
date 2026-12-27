"""Cross-file Terraform variable, locals, tfvars, and expression resolver."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import hcl2
from pydantic import BaseModel, Field

from infera.parsers.hcl_normalizer import (
    normalize_hcl_attributes,
    strip_interpolation,
    unquote_hcl_string,
)

_VAR_DIRECT_RE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_-]*)$")
_LOCAL_DIRECT_RE = re.compile(r"^local\.([A-Za-z_][A-Za-z0-9_-]*)$")
_INTERP_TOKEN_RE = re.compile(r"\$\{([^{}]+)\}")
_TERNARY_RE = re.compile(r"^\s*(.+?)\s*\?\s*(.+?)\s*:\s*(.+?)\s*$")
_EQ_RE = re.compile(r"^\s*(.+?)\s*(==|!=)\s*(.+?)\s*$")


class UnresolvedRef(BaseModel):
    """Sentinel representing an unresolved Terraform `var.*` or `local.*` reference."""

    expression: str

    def __str__(self) -> str:
        return f"${{{self.expression}}}"


def is_unresolved(value: Any) -> bool:
    """Return True if a parsed attribute value is an UnresolvedRef sentinel."""
    return isinstance(value, UnresolvedRef)


class TerraformContext(BaseModel):
    """Resolved variables and locals for a single Terraform module directory."""

    variables: dict[str, Any] = Field(default_factory=dict)
    variable_types: dict[str, str] = Field(default_factory=dict)
    locals_map: dict[str, Any] = Field(default_factory=dict)
    raw_locals: dict[str, Any] = Field(default_factory=dict)


def _load_tfvars_file(path: Path) -> dict[str, Any]:
    """Load a `.tfvars` or `.tfvars.json` file into normalized key/value pairs."""
    if not path.is_file():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}

    if path.suffix.lower() == ".json":
        try:
            loaded = json.loads(text)
            if isinstance(loaded, dict):
                return normalize_hcl_attributes(loaded)
        except json.JSONDecodeError:
            return {}
        return {}

    try:
        parsed = hcl2.loads(text)
    except Exception:
        return {}
    if isinstance(parsed, dict):
        return normalize_hcl_attributes(parsed)
    return {}


class TerraformResolver:
    """Resolves Terraform variables, tfvars overrides, locals, and simple expressions."""

    def __init__(self, var_files: list[Path] | None = None) -> None:
        self.var_files = list(var_files) if var_files else []
        self._cache: dict[Path, TerraformContext] = {}
        self._hcl_cache: dict[Path, tuple[int, dict[str, Any] | None]] = {}

    def parse_hcl_cached(self, path: Path, content: str | None = None) -> dict[str, Any] | None:
        """Parse an HCL2 file once per (resolved_path, mtime_ns) and cache the raw dict."""
        resolved = path.resolve()
        try:
            mtime_ns = resolved.stat().st_mtime_ns
        except OSError:
            return None
        cached = self._hcl_cache.get(resolved)
        if cached is not None and cached[0] == mtime_ns:
            return cached[1]
        if content is None:
            try:
                content = resolved.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return None
        try:
            parsed = hcl2.loads(content)
            result = parsed if isinstance(parsed, dict) else None
        except Exception:
            result = None
        self._hcl_cache[resolved] = (mtime_ns, result)
        return result

    def build_context(
        self,
        module_dir: Path,
        var_files: list[Path] | None = None,
    ) -> TerraformContext:
        """Build a TerraformContext for `module_dir` obeying Terraform precedence.

        Precedence (highest to lowest):
        1. Explicit `--var-file` files (in provided order)
        2. `*.auto.tfvars` / `*.auto.tfvars.json` (sorted lexically)
        3. `terraform.tfvars` / `terraform.tfvars.json`
        4. `variable` block `default` values
        """
        resolved_dir = module_dir.resolve()
        effective_var_files = var_files if var_files is not None else self.var_files
        cache_eligible = var_files is None
        if cache_eligible and resolved_dir in self._cache:
            return self._cache[resolved_dir]

        variables: dict[str, Any] = {}
        variable_types: dict[str, str] = {}
        raw_locals: dict[str, Any] = {}

        # Step 1: Collect variable defaults and raw locals from all `.tf` files in module_dir.
        if resolved_dir.is_dir():
            for tf_file in sorted(resolved_dir.glob("*.tf")):
                if not tf_file.is_file():
                    continue
                parsed = self.parse_hcl_cached(tf_file)
                if not isinstance(parsed, dict):
                    continue

                for var_entry in parsed.get("variable", []):
                    if not isinstance(var_entry, dict):
                        continue
                    for raw_name, raw_body in var_entry.items():
                        vname = unquote_hcl_string(str(raw_name))
                        if not isinstance(raw_body, dict):
                            continue
                        norm_body = normalize_hcl_attributes(raw_body)
                        if "type" in norm_body:
                            variable_types[vname] = str(norm_body["type"])
                        if "default" in norm_body:
                            variables[vname] = norm_body["default"]

                for locals_entry in parsed.get("locals", []):
                    if not isinstance(locals_entry, dict):
                        continue
                    norm_locals = normalize_hcl_attributes(locals_entry)
                    for lname, lval in norm_locals.items():
                        raw_locals[lname] = lval

            # Step 2: terraform.tfvars(.json)
            for candidate_name in ("terraform.tfvars", "terraform.tfvars.json"):
                candidate = resolved_dir / candidate_name
                if candidate.is_file():
                    variables.update(_load_tfvars_file(candidate))

            # Step 3: *.auto.tfvars and *.auto.tfvars.json (sorted)
            auto_files = sorted(
                [
                    *resolved_dir.glob("*.auto.tfvars"),
                    *resolved_dir.glob("*.auto.tfvars.json"),
                ],
                key=lambda p: p.name,
            )
            for auto_file in auto_files:
                variables.update(_load_tfvars_file(auto_file))

        # Step 4: Explicit --var-file overrides (highest precedence)
        for vf in effective_var_files:
            vf_path = vf if vf.is_absolute() else (resolved_dir / vf)
            if not vf_path.is_file() and vf.is_file():
                vf_path = vf
            variables.update(_load_tfvars_file(vf_path))

        ctx = TerraformContext(
            variables=variables,
            variable_types=variable_types,
            raw_locals=raw_locals,
            locals_map={},
        )

        # Step 5: Iteratively resolve chained locals (bounded passes to guard cycles).
        for _ in range(6):
            changed = False
            for lname, raw_val in ctx.raw_locals.items():
                resolved = self.resolve_value(raw_val, ctx)
                if ctx.locals_map.get(lname) != resolved:
                    ctx.locals_map[lname] = resolved
                    changed = True
            if not changed:
                break

        if cache_eligible:
            self._cache[resolved_dir] = ctx
        return ctx

    def resolve_value(self, value: Any, ctx: TerraformContext) -> Any:
        """Recursively resolve `var.*`, `local.*`, interpolations, and ternaries."""
        if isinstance(value, UnresolvedRef):
            return value
        if isinstance(value, dict):
            return {k: self.resolve_value(v, ctx) for k, v in value.items()}
        if isinstance(value, list):
            return [self.resolve_value(item, ctx) for item in value]
        if isinstance(value, str):
            return self._resolve_string(value, ctx)
        return value

    def _resolve_string(self, text: str, ctx: TerraformContext) -> Any:
        stripped = text.strip()

        # Case 1: Single full interpolation `${...}` -> may resolve to non-string (bool/list/dict).
        if stripped.startswith("${") and stripped.endswith("}"):
            inner = strip_interpolation(stripped)
            if inner != stripped:
                return self._resolve_expression(inner, ctx, original=text)

        # Case 2: Bare expression (ternary, var.*, local.*) without `${...}` wrapper.
        if "${" not in stripped and "\n" not in stripped:
            direct = self._try_resolve_direct_or_ternary(stripped, ctx)
            if direct is not _NO_MATCH:
                return direct

        # Case 3: String containing one or more `${...}` interpolations (e.g. "${var.env}-rag-bucket").
        if "${" in text:
            def _replace(match: re.Match[str]) -> str:
                expr = match.group(1).strip()
                resolved = self._resolve_expression(expr, ctx, original=match.group(0))
                if isinstance(resolved, UnresolvedRef):
                    return match.group(0)
                if isinstance(resolved, bool):
                    return "true" if resolved else "false"
                if isinstance(resolved, (str, int, float)):
                    return str(resolved)
                return match.group(0)

            return _INTERP_TOKEN_RE.sub(_replace, text)

        return text

    def _try_resolve_direct_or_ternary(self, expr: str, ctx: TerraformContext) -> Any:
        if expr.startswith("var.") and _VAR_DIRECT_RE.match(expr):
            name = expr[4:]
            if name in ctx.variables:
                return ctx.variables[name]
            return UnresolvedRef(expression=expr)

        if expr.startswith("local.") and _LOCAL_DIRECT_RE.match(expr):
            name = expr[6:]
            if name in ctx.locals_map:
                return ctx.locals_map[name]
            return UnresolvedRef(expression=expr)

        if "?" in expr and ":" in expr and "://" not in expr and "arn:" not in expr:
            return self._resolve_ternary(expr, ctx)

        return _NO_MATCH

    def _resolve_expression(
        self,
        expr: str,
        ctx: TerraformContext,
        *,
        original: str,
    ) -> Any:
        cleaned = expr.strip()

        # Boolean literal
        if cleaned.lower() == "true":
            return True
        if cleaned.lower() == "false":
            return False

        # Quoted string literal
        unquoted = unquote_hcl_string(cleaned)
        if unquoted != cleaned:
            return unquoted

        # Numeric literal
        if re.fullmatch(r"-?\d+", cleaned):
            return int(cleaned)

        # Direct var.* / local.* / ternary
        direct = self._try_resolve_direct_or_ternary(cleaned, ctx)
        if direct is not _NO_MATCH:
            return direct

        # Equality comparison (standalone)
        eq_match = _EQ_RE.match(cleaned)
        if eq_match is not None:
            cond_val = self._eval_condition(cleaned, ctx)
            if cond_val is not None:
                return cond_val

        # Preserve resource/data references and complex HCL expressions untouched.
        return original

    def _resolve_ternary(self, expr: str, ctx: TerraformContext) -> Any:
        match = _TERNARY_RE.match(expr)
        if match is None:
            return _NO_MATCH
        cond_expr, true_expr, false_expr = match.group(1), match.group(2), match.group(3)
        cond_val = self._eval_condition(cond_expr, ctx)
        if cond_val is None:
            return UnresolvedRef(expression=expr)
        chosen = true_expr.strip() if cond_val else false_expr.strip()
        resolved_branch = self._resolve_expression(chosen, ctx, original=chosen)
        if isinstance(resolved_branch, str):
            return unquote_hcl_string(resolved_branch)
        return resolved_branch

    def _eval_condition(self, cond: str, ctx: TerraformContext) -> bool | None:
        text = cond.strip()
        if text.startswith("(") and text.endswith(")"):
            text = text[1:-1].strip()

        negate = False
        if text.startswith("!") and not text.startswith("!="):
            negate = True
            text = text[1:].strip()

        eq_match = _EQ_RE.match(text)
        if eq_match is not None:
            left_raw, op, right_raw = eq_match.group(1), eq_match.group(2), eq_match.group(3)
            left = self._resolve_expression(left_raw, ctx, original=left_raw)
            right = self._resolve_expression(right_raw, ctx, original=right_raw)
            if isinstance(left, UnresolvedRef) or isinstance(right, UnresolvedRef):
                return None
            # Reject unresolved resource references inside equality checks.
            if (isinstance(left, str) and left == left_raw.strip() and "." in left) or (
                isinstance(right, str) and right == right_raw.strip() and "." in right
            ):
                return None
            result = (left == right) if op == "==" else (left != right)
            return (not result) if negate else result

        val = self._resolve_expression(text, ctx, original=text)
        if isinstance(val, bool):
            return (not val) if negate else val
        return None


_NO_MATCH = object()
