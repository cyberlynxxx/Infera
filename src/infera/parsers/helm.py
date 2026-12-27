"""Offline deterministic Helm Chart parser (no `helm` binary required)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from infera.models.resource import ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, load_yaml_documents_with_lines, to_posix_relpath
from infera.parsers.kubernetes import KubernetesParser

_COMMENT_RE = re.compile(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", re.DOTALL)
_BLOCK_RE = re.compile(r"\{\{-?\s*(if|else(?:\s+if)?|end)\b(.*?)\s*-?\}\}", re.DOTALL)
_EXPR_RE = re.compile(r"\{\{-?\s*(.*?)\s*-?\}\}", re.DOTALL)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def _lookup_path(ctx: dict[str, Any], path_expr: str) -> tuple[bool, Any]:
    cleaned = path_expr.strip().lstrip(".")
    if not cleaned:
        return (False, None)
    cur: Any = ctx
    for part in cleaned.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return (False, None)
    return (True, cur)


def _eval_truthy(val: Any) -> bool:
    if val is None or val is False:
        return False
    return val not in ("", 0, [], {})


def _parse_literal(token: str) -> Any:
    tok = token.strip()
    if (len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"') or (
        len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'"
    ):
        return tok[1:-1]
    if tok.lower() == "true":
        return True
    if tok.lower() == "false":
        return False
    if re.fullmatch(r"-?\d+", tok):
        return int(tok)
    return tok


def _eval_condition(cond_expr: str, ctx: dict[str, Any]) -> bool:
    text = cond_expr.strip()
    if text.startswith("not "):
        return not _eval_condition(text[4:], ctx)
    eq_match = re.match(r"^eq\s+(\S+)\s+(\S+)$", text)
    if eq_match is not None:
        a_ok, a_val = _resolve_arg(eq_match.group(1), ctx)
        b_ok, b_val = _resolve_arg(eq_match.group(2), ctx)
        return a_ok and b_ok and a_val == b_val
    ne_match = re.match(r"^ne\s+(\S+)\s+(\S+)$", text)
    if ne_match is not None:
        a_ok, a_val = _resolve_arg(ne_match.group(1), ctx)
        b_ok, b_val = _resolve_arg(ne_match.group(2), ctx)
        return (a_val if a_ok else None) != (b_val if b_ok else None)
    ok, val = _lookup_path(ctx, text)
    return ok and _eval_truthy(val)


def _resolve_arg(token: str, ctx: dict[str, Any]) -> tuple[bool, Any]:
    tok = token.strip()
    if tok.startswith("."):
        return _lookup_path(ctx, tok)
    return (True, _parse_literal(tok))


def _resolve_conditionals(template: str, ctx: dict[str, Any]) -> str:
    """Resolve nested `{{- if ... }} ... {{- else }} ... {{- end }}` blocks deterministically."""
    tokens = list(_BLOCK_RE.finditer(template))
    if not tokens:
        return template

    out: list[str] = []
    # Stack frames: (parent_active, current_branch_active, any_branch_taken)
    stack: list[list[bool]] = []
    pos = 0

    def _active() -> bool:
        return all(frame[1] for frame in stack)

    for match in tokens:
        if _active():
            out.append(template[pos : match.start()])
        pos = match.end()

        kind = match.group(1).strip()
        arg = match.group(2).strip()
        if kind == "if":
            parent_on = _active()
            cond = _eval_condition(arg, ctx) if parent_on else False
            stack.append([parent_on, parent_on and cond, cond])
        elif kind == "else":
            if stack:
                frame = stack[-1]
                if frame[0] and not frame[2]:
                    frame[1] = True
                    frame[2] = True
                else:
                    frame[1] = False
        elif kind.startswith("else"):
            if stack:
                frame = stack[-1]
                if frame[0] and not frame[2]:
                    cond = _eval_condition(arg, ctx)
                    frame[1] = cond
                    frame[2] = cond
                else:
                    frame[1] = False
        elif kind == "end" and stack:
            stack.pop()

    if _active():
        out.append(template[pos:])
    return "".join(out)


def _split_pipeline(expr: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_quote: str | None = None
    for ch in expr:
        if in_quote is not None:
            cur.append(ch)
            if ch == in_quote:
                in_quote = None
        elif ch in {'"', "'"}:
            in_quote = ch
            cur.append(ch)
        elif ch == "|":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _render_expr(expr: str, ctx: dict[str, Any]) -> str:
    stages = _split_pipeline(expr)
    if not stages:
        return ""

    first = stages[0]
    val: Any = ""
    if first.startswith("toYaml "):
        ref = first[7:].strip()
        ok, raw = _lookup_path(ctx, ref)
        if not ok or raw is None:
            return ""
        val = yaml.safe_dump(raw, sort_keys=False).rstrip("\n")
    elif first.startswith("include "):
        # Safe deterministic fallback for helper labels like `{{ include "chart.fullname" . }}`.
        release_name = str(ctx.get("Release", {}).get("Name", "release"))
        chart_name = str(ctx.get("Chart", {}).get("Name", "chart"))
        val = f"{release_name}-{chart_name}" if release_name != chart_name else chart_name
    elif first.startswith("."):
        ok, raw = _lookup_path(ctx, first)
        val = raw if ok else None
    else:
        val = _parse_literal(first)

    for stage in stages[1:]:
        if stage.startswith("default "):
            default_tok = stage[8:].strip()
            if not _eval_truthy(val):
                _, val = _resolve_arg(default_tok, ctx)
        elif stage == "quote":
            s = "" if val is None else str(val)
            escaped = s.replace("\\", "\\\\").replace('"', '\\"')
            val = f'"{escaped}"'
        elif stage == "upper":
            val = str(val).upper() if val is not None else ""
        elif stage == "lower":
            val = str(val).lower() if val is not None else ""
        elif stage.startswith("nindent "):
            try:
                spaces = int(stage[8:].strip())
            except ValueError:
                spaces = 0
            text = "" if val is None else str(val)
            if not text:
                return ""
            pad = " " * spaces
            val = "\n" + "\n".join(pad + line for line in text.splitlines())
        elif stage.startswith("indent "):
            try:
                spaces = int(stage[7:].strip())
            except ValueError:
                spaces = 0
            text = "" if val is None else str(val)
            pad = " " * spaces
            val = "\n".join(pad + line for line in text.splitlines())

    if val is None:
        return ""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (dict, list)):
        return yaml.safe_dump(val, sort_keys=False).rstrip("\n")
    return str(val)


def render_helm_template(template_text: str, ctx: dict[str, Any]) -> str:
    """Render common Helm/Go template directives offline without the `helm` binary."""
    stripped = _COMMENT_RE.sub("", template_text)
    with_conds = _resolve_conditionals(stripped, ctx)

    def _repl(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if not inner:
            return ""
        return _render_expr(inner, ctx)

    rendered = _EXPR_RE.sub(_repl, with_conds)
    return rendered


class HelmParser(BaseParser):
    """Parses Helm charts offline using Chart.yaml, values.yaml, and templates/*.yaml."""

    def __init__(self, helm_values: list[Path] | None = None) -> None:
        self.helm_values = list(helm_values) if helm_values else []
        self._k8s_parser = KubernetesParser()

    def can_parse(self, path: Path) -> bool:
        return path.name.lower() == "chart.yaml" and path.is_file()

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        chart_dir = path.resolve().parent
        templates_dir = chart_dir / "templates"
        if not templates_dir.is_dir():
            return []

        try:
            chart_meta = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            chart_meta = {}
        if not isinstance(chart_meta, dict):
            chart_meta = {}

        values: dict[str, Any] = {}
        values_file = chart_dir / "values.yaml"
        if values_file.is_file():
            try:
                loaded = yaml.safe_load(values_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    values = loaded
            except (OSError, yaml.YAMLError):
                values = {}

        for override_path in self.helm_values:
            candidate = (
                override_path
                if override_path.is_absolute()
                else (chart_dir / override_path)
            )
            if not candidate.is_file() and override_path.is_file():
                candidate = override_path
            if candidate.is_file():
                try:
                    loaded = yaml.safe_load(candidate.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        values = _deep_merge(values, loaded)
                except (OSError, yaml.YAMLError):
                    continue

        chart_name = str(chart_meta.get("name") or chart_dir.name)
        release_name = str(values.get("fullnameOverride") or chart_name)
        ctx: dict[str, Any] = {
            "Values": values,
            "Chart": chart_meta,
            "Release": {
                "Name": release_name,
                "Namespace": str(values.get("namespace") or "default"),
            },
        }

        rel_chart = to_posix_relpath(chart_dir, root_dir)
        all_nodes: list[ResourceNode] = []

        for tpl_file in sorted(templates_dir.rglob("*")):
            if not tpl_file.is_file() or tpl_file.suffix.lower() not in {".yaml", ".yml"}:
                continue
            try:
                raw_tpl = tpl_file.read_text(encoding="utf-8")
            except OSError:
                continue
            rendered = render_helm_template(raw_tpl, ctx)
            try:
                docs = load_yaml_documents_with_lines(rendered)
            except Exception:
                continue

            rel_tpl = to_posix_relpath(tpl_file, root_dir)
            tpl_nodes = self._k8s_parser._parse_documents(
                docs,
                rel_path=rel_tpl,
                scope=rel_chart,
                source=ResourceSource.HELM,
            )
            for node in tpl_nodes:
                node.metadata["helm_chart"] = chart_name
                node.metadata["helm_release"] = release_name
                node.metadata["chart_path"] = rel_chart
                all_nodes.append(node)

        return all_nodes
