"""Defensive normalization layer for python-hcl2 AST quirks and Terraform references."""

from __future__ import annotations

import json
import re
from typing import Any

import hcl2

# HCL reference prefixes that are not direct resource addresses.
_IGNORED_REF_PREFIXES = frozenset(
    {
        "var",
        "local",
        "path",
        "each",
        "count",
        "self",
        "module",
        "terraform",
        "null",
        "true",
        "false",
        "aws",
        "google",
        "azurerm",
        "kubernetes",
    }
)

# Match Terraform resource / data references inside expressions.
_DATA_REF_PATTERN = re.compile(
    r"\bdata\.([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\.[A-Za-z0-9_*\[\]\"-]+)*"
)
_RESOURCE_REF_PATTERN = re.compile(
    r"\b([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\.[A-Za-z0-9_*\[\]\"-]+)*"
)
_SINGLE_INTERP_PATTERN = re.compile(r"^\$\{(.*)\}$", re.DOTALL)
_JSONENCODE_PATTERN = re.compile(r"^\s*jsonencode\((.*)\)\s*$", re.DOTALL)

# Genuine list-valued HCL attributes that may hold a single dict element and must stay lists.
_ALWAYS_LIST_KEYS = frozenset(
    {
        "statement",
        "ingress",
        "egress",
        "rule",
        "rules",
        "production_variants",
        "service_accounts",
        "role_policy_arns",
        "bindings",
        "members",
        "subnet_ids",
        "security_group_ids",
    }
)


def unquote_hcl_string(value: str) -> str:
    """Strip literal outer double quotes produced by python-hcl2 >= 7.x."""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        inner = stripped[1:-1]
        # Avoid unquoting if the string contains unescaped quotes separating tokens.
        try:
            decoded = json.loads(stripped)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            return inner
    return value


def strip_interpolation(value: str) -> str:
    """Strip a single outer `${...}` wrapper if it encloses the entire string."""
    stripped = value.strip()
    match = _SINGLE_INTERP_PATTERN.match(stripped)
    if match is None:
        return stripped
    inner = match.group(1).strip()
    # Ensure the opening `${` actually matches the final `}` (balanced braces).
    depth = 0
    for _idx, ch in enumerate(inner):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return stripped
    if depth != 0:
        return stripped
    return inner


def unwrap_single_block(value: Any) -> dict[str, Any] | None:
    """Safely unwrap a nested HCL2 block represented as `[dict]` or `dict`."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        return value[0]
    return None


def as_list(value: Any) -> list[Any]:
    """Normalize a scalar, dict, None, or list into a Python list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def as_bool(value: Any, default: bool | None = None) -> bool | None:
    """Convert bool or stringified HCL boolean literals safely."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return default


def as_str(value: Any) -> str | None:
    """Safely coerce a scalar attribute into a stripped string, or None."""
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    if type(value).__name__ == "UnresolvedRef":
        return None
    text = str(value).strip()
    return text if text else None


def normalize_hcl_attributes(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize python-hcl2 parsed resource attributes recursively.

    Handles:
    - Literal outer double quotes on keys and string values (python-hcl2 >= 7.x).
    - Internal metadata keys (`__is_block__`, `__start_line__`, `__end_line__`).
    - Single-element list wrappers around nested blocks (except known list keys).
    - Stringified booleans `"true"` / `"false"` on scalar fields.
    - Recursive normalization inside dicts and lists.
    """
    normalized: dict[str, Any] = {}
    for raw_key, value in raw.items():
        key = unquote_hcl_string(raw_key) if isinstance(raw_key, str) else str(raw_key)
        if key in {"__start_line__", "__end_line__", "__is_block__"}:
            continue
        normalized[key] = _normalize_value(key, value)
    return normalized


def _normalize_value(key: str, value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        unquoted = unquote_hcl_string(value)
        lowered = unquoted.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
        return unquoted
    if isinstance(value, dict):
        return normalize_hcl_attributes(value)
    if isinstance(value, list):
        if (
            len(value) == 1
            and isinstance(value[0], dict)
            and key not in _ALWAYS_LIST_KEYS
        ):
            return normalize_hcl_attributes(value[0])
        return [_normalize_value(key, item) for item in value]
    return value


def _extract_refs_from_string(text: str) -> list[str]:
    """Extract normalized Terraform resource/data addresses from an expression string."""
    refs: list[str] = []
    # Skip URLs and bare filenames / strings that are unlikely to be HCL references
    # unless they contain an interpolation or look like an HCL expression.
    candidates: list[str] = []
    if "${" in text:
        for interp in re.findall(r"\$\{([^}]+)\}", text):
            candidates.append(interp)
    else:
        stripped = text.strip()
        # Avoid matching JSON documents, ARNs, URLs, or multiline prose as bare refs.
        if (
            "\n" not in stripped
            and "://" not in stripped
            and not stripped.startswith("{")
            and not stripped.startswith("[")
            and not stripped.startswith("arn:")
            and not stripped.startswith("/")
        ):
            candidates.append(stripped)

    for candidate in candidates:
        # Remove quoted string literals inside expressions to avoid false matches.
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', " ", candidate)
        cleaned = re.sub(r"'(?:\\.|[^'\\])*'", " ", cleaned)

        data_spans: list[tuple[int, int]] = []
        for dmatch in _DATA_REF_PATTERN.finditer(cleaned):
            dtype, dname = dmatch.group(1), dmatch.group(2)
            addr = f"data.{dtype}.{dname}"
            if addr not in refs:
                refs.append(addr)
            data_spans.append((dmatch.start(), dmatch.end()))

        for rmatch in _RESOURCE_REF_PATTERN.finditer(cleaned):
            start = rmatch.start()
            # Skip matches that fall inside a `data.<type>.<name>` span.
            if any(span_start <= start < span_end for span_start, span_end in data_spans):
                continue
            rtype, rname = rmatch.group(1), rmatch.group(2)
            if rtype in _IGNORED_REF_PREFIXES or rtype == "data":
                continue
            # Require at least one underscore or known provider prefix for Terraform resource types
            # to avoid matching plain words like `foo.bar` or file names like `model.bin`.
            if "_" not in rtype:
                continue
            addr = f"{rtype}.{rname}"
            if addr not in refs:
                refs.append(addr)

    return refs


def extract_terraform_references(obj: Any) -> list[str]:
    """Recursively collect deduplicated Terraform resource/data references from any structure."""
    seen: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            for ref in _extract_refs_from_string(node):
                if ref not in seen:
                    seen.append(ref)
        elif isinstance(node, dict):
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(obj)
    return seen


def _extract_raw_policy_json(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if stripped.startswith("${") and stripped.endswith("}"):
        stripped = strip_interpolation(stripped)

    # Case 1: Direct JSON document (e.g., from heredoc <<EOF ... EOF).
    if stripped.startswith("{"):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, dict):
                return loaded
        except json.JSONDecodeError:
            pass

    # Case 2: python-hcl2 `jsonencode({...})` string expression.
    je_match = _JSONENCODE_PATTERN.match(stripped)
    if je_match is not None:
        inner = je_match.group(1).strip()
        parsed_hcl = _parse_hcl_expression_object(inner)
        if parsed_hcl is not None:
            return parsed_hcl

    return None


def _parse_hcl_expression_object(expr: str) -> dict[str, Any] | None:
    """Parse an HCL object literal (e.g., inside `jsonencode(...)`) into a dict."""
    try:
        loaded_json = json.loads(expr)
        if isinstance(loaded_json, dict):
            return loaded_json
    except json.JSONDecodeError:
        pass

    # Wrap in a synthetic HCL attribute assignment and parse via python-hcl2.
    try:
        wrapped = f"doc = {expr}\n"
        parsed = hcl2.loads(wrapped)
    except Exception:
        parsed = None

    if isinstance(parsed, dict) and isinstance(parsed.get("doc"), dict):
        cleaned = _clean_jsonencode_dict(parsed["doc"])
        if isinstance(cleaned, dict):
            return cleaned

    # Fallback for unquoted keys or mixed syntax in python-hcl2 jsonencode output
    # (e.g., Python-repr-like or relaxed JSON inside jsonencode strings).
    try:
        quoted = re.sub(r"([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=", r'\1"\2":', expr)
        quoted = quoted.replace("=", ":")
        quoted = re.sub(r",\s*([}\]])", r"\1", quoted)
        loaded = json.loads(quoted)
        if isinstance(loaded, dict):
            return loaded
    except json.JSONDecodeError:
        pass

    return None


def _clean_jsonencode_dict(obj: Any) -> Any:
    """Unwrap quote and metadata artifacts left by python-hcl2 inside parsed jsonencode dicts."""
    if isinstance(obj, dict):
        return {
            unquote_hcl_string(str(k)): _clean_jsonencode_dict(v)
            for k, v in obj.items()
            if k not in {"__is_block__", "__start_line__", "__end_line__"}
        }
    if isinstance(obj, list):
        return [_clean_jsonencode_dict(item) for item in obj]
    if isinstance(obj, str):
        return unquote_hcl_string(obj)
    return obj


def parse_embedded_policy_doc(raw: Any) -> dict[str, Any] | None:
    """Parse an IAM / OpenSearch policy document from dict, JSON string, or jsonencode(...)."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        return _extract_raw_policy_json(raw)
    return None
