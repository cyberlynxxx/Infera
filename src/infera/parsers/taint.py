"""Deterministic Python intra/interprocedural AST taint engine."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any

_ROUTE_DECORATOR_VERBS = frozenset({"get", "post", "put", "delete", "patch", "route"})
_TOOL_DECORATOR_LEAVES = frozenset({"tool"})
_WEB_SOURCE_ATTRS = frozenset(
    {"request.json", "request.args", "request.form", "request.body", "request.values", "request.data"}
)
_WEB_SOURCE_CALLS = frozenset({"request.get_json", "input", "Body", "Query", "Form"})
_LLM_VAR_TOKENS = (
    "llm_output",
    "llm_out",
    "model_output",
    "model_out",
    "agent_output",
    "completion",
    "ai_reply",
    "ai_output",
    "generated_code",
    "tool_output",
)
_SANITIZER_CALLS = frozenset(
    {
        "shlex.quote",
        "ast.literal_eval",
        "int",
        "float",
        "bool",
        "urllib.parse.quote",
        "urllib.parse.quote_plus",
        "quote",
        "escape",
        "html.escape",
    }
)
_SSRF_SINKS = frozenset(
    {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.request",
        "client.get",
        "client.post",
        "urllib.request.urlopen",
        "urlopen",
    }
)
_SQLI_SINKS = frozenset({"cursor.execute", "cur.execute", "session.execute", "conn.execute", "db.execute"})
_CMD_PATH_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
        "os.system",
        "os.popen",
        "eval",
        "exec",
        "open",
    }
)
_PATH_METHOD_SINKS = frozenset({"read_text", "write_text", "read_bytes", "write_bytes", "unlink"})


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _has_route_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        leaf = _dotted_name(target).rsplit(".", 1)[-1].lower()
        if leaf in _ROUTE_DECORATOR_VERBS:
            return True
    return False


def _has_tool_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        leaf = _dotted_name(target).rsplit(".", 1)[-1].lower()
        if leaf in _TOOL_DECORATOR_LEAVES:
            return True
    return False


def _raw_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names = [a.arg for a in fn.args.posonlyargs] + [a.arg for a in fn.args.args]
    return [n for n in names if n not in {"self", "cls"}]


def _func_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names = [a.arg for a in fn.args.posonlyargs] + [a.arg for a in fn.args.args] + [a.arg for a in fn.args.kwonlyargs]
    return [n for n in names if n not in {"self", "cls", "request", "db", "conn", "session", "cursor"}]


def _collect_guarded_vars(test: ast.AST) -> set[str]:
    """Recognize allowlist/fullmatch guards (`if x not in ALLOWED`, `if not re.fullmatch(..., x)`)."""
    guarded: set[str] = set()
    if (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and any(isinstance(op, (ast.In, ast.NotIn)) for op in test.ops)
    ):
        guarded.add(test.left.id)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        guarded.update(_collect_guarded_vars(test.operand))
    if isinstance(test, ast.Call):
        cname = _dotted_name(test.func)
        if cname.endswith("fullmatch") and len(test.args) >= 2 and isinstance(test.args[1], ast.Name):
            guarded.add(test.args[1].id)
    if isinstance(test, ast.BoolOp):
        for v in test.values:
            guarded.update(_collect_guarded_vars(v))
    return guarded


@dataclass
class _TaintInfo:
    source_desc: str
    source_line: int
    trace: list[str] = field(default_factory=list)


@dataclass
class _HelperSummary:
    name: str
    params: list[str]
    return_taints_from: set[int] = field(default_factory=set)
    sink_params: list[tuple[int, str, str, int]] = field(default_factory=list)  # (param_idx, sink_kind, sink_call, line)


def _expr_taint(
    node: ast.AST,
    env: dict[str, _TaintInfo],
    helpers: dict[str, _HelperSummary],
    sanitized: set[str],
) -> tuple[_TaintInfo | None, str]:
    """Return (TaintInfo, reason) if `node` carries untrusted taint, else (None, '')."""
    if isinstance(node, ast.Constant):
        return (None, "")

    if isinstance(node, ast.Call):
        cname = _dotted_name(node.func)
        leaf = cname.rsplit(".", 1)[-1]
        if cname in _SANITIZER_CALLS or leaf in _SANITIZER_CALLS:
            return (None, "")
        if cname in _WEB_SOURCE_CALLS or leaf in _WEB_SOURCE_CALLS:
            return (
                _TaintInfo(
                    source_desc=f"{cname}()",
                    source_line=node.lineno,
                    trace=[f"L{node.lineno}: source {cname}()"],
                ),
                f"{cname}()",
            )
        # Interprocedural return propagation for single-file helpers.
        helper = helpers.get(leaf)
        if helper is not None and helper.return_taints_from:
            for idx in sorted(helper.return_taints_from):
                if idx < len(node.args):
                    arg_t, _ = _expr_taint(node.args[idx], env, helpers, sanitized)
                    if arg_t is not None:
                        return (
                            _TaintInfo(
                                source_desc=arg_t.source_desc,
                                source_line=arg_t.source_line,
                                trace=[
                                    *arg_t.trace,
                                    f"L{node.lineno}: passed through helper {helper.name}()",
                                ],
                            ),
                            f"{helper.name}()",
                        )
        # Check receiver or args for string methods like `.format(...)`, `.strip()`, `.replace()`.
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "format",
            "strip",
            "lstrip",
            "rstrip",
            "lower",
            "upper",
            "replace",
            "join",
            "get",
            "encode",
            "decode",
        }:
            recv_t, _ = _expr_taint(node.func.value, env, helpers, sanitized)
            if recv_t is not None:
                return (recv_t, f".{node.func.attr}()")
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                arg_t, _ = _expr_taint(arg, env, helpers, sanitized)
                if arg_t is not None:
                    return (arg_t, f".{node.func.attr}()")
        return (None, "")

    if isinstance(node, ast.Name):
        if node.id in sanitized:
            return (None, "")
        if node.id in env:
            return (env[node.id], node.id)
        low = node.id.lower()
        if any(tok in low for tok in _LLM_VAR_TOKENS):
            return (
                _TaintInfo(
                    source_desc=f"LLM output variable '{node.id}'",
                    source_line=node.lineno,
                    trace=[f"L{node.lineno}: source LLM output '{node.id}'"],
                ),
                node.id,
            )
        return (None, "")

    if isinstance(node, ast.Attribute):
        dname = _dotted_name(node)
        if dname in _WEB_SOURCE_ATTRS:
            return (
                _TaintInfo(
                    source_desc=dname,
                    source_line=node.lineno,
                    trace=[f"L{node.lineno}: source {dname}"],
                ),
                dname,
            )
        if node.attr in {"choices", "content"}:
            return (
                _TaintInfo(
                    source_desc=f"LLM response ({dname or node.attr})",
                    source_line=node.lineno,
                    trace=[f"L{node.lineno}: source LLM response '{dname or node.attr}'"],
                ),
                dname or node.attr,
            )
        return _expr_taint(node.value, env, helpers, sanitized)

    if isinstance(node, ast.Subscript):
        return _expr_taint(node.value, env, helpers, sanitized)

    if isinstance(node, ast.JoinedStr):
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                pt, _ = _expr_taint(part.value, env, helpers, sanitized)
                if pt is not None:
                    return (pt, "f-string")
        return (None, "")

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        lt, _ = _expr_taint(node.left, env, helpers, sanitized)
        if lt is not None:
            return (lt, "string concat")
        rt, _ = _expr_taint(node.right, env, helpers, sanitized)
        if rt is not None:
            return (rt, "string concat")
        return (None, "")

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            et, _ = _expr_taint(elt, env, helpers, sanitized)
            if et is not None:
                return (et, "container")
        return (None, "")

    if isinstance(node, ast.Dict):
        for v in node.values:
            if v is not None:
                vt, _ = _expr_taint(v, env, helpers, sanitized)
                if vt is not None:
                    return (vt, "dict")
        return (None, "")

    return (None, "")


def _classify_sink(call: ast.Call) -> tuple[str | None, str, ast.AST | None]:
    """Return (sink_kind, call_name, checked_arg_node)."""
    cname = _dotted_name(call.func)
    leaf = cname.rsplit(".", 1)[-1]

    if cname in _SSRF_SINKS and call.args:
        return ("ssrf", cname, call.args[0])
    if (cname in _SQLI_SINKS or leaf == "execute") and call.args:
        # Parameterized SQL: literal string query with placeholders is safe.
        if isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
            return (None, cname, None)
        return ("sqli", cname, call.args[0])
    if (cname in _CMD_PATH_SINKS or cname.startswith("subprocess.")) and call.args:
        return ("cmd_or_path", cname, call.args[0])
    if isinstance(call.func, ast.Attribute) and call.func.attr in _PATH_METHOD_SINKS:
        return ("cmd_or_path", cname, call.func.value)
    return (None, cname, None)


def _scan_body(
    stmts: list[ast.stmt],
    env: dict[str, _TaintInfo],
    helpers: dict[str, _HelperSummary],
    sanitized: set[str],
    flows: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> set[str]:
    """Walk statements, propagate taint, collect sink hits, and return tainted return names."""
    returned_sources: set[str] = set()

    for stmt in stmts:
        if isinstance(stmt, ast.If):
            guarded = _collect_guarded_vars(stmt.test)
            # Detect early-exit allowlist guard: `if x not in ALLOWED: raise/return`
            exits = bool(stmt.body) and all(
                isinstance(s, (ast.Raise, ast.Return)) for s in stmt.body
            )
            if exits and guarded:
                sanitized.update(guarded)
                _scan_body(stmt.orelse, env, helpers, sanitized, flows, seen)
                continue
            body_san = set(sanitized) | (guarded if not isinstance(stmt.test, ast.UnaryOp) else set())
            returned_sources |= _scan_body(stmt.body, dict(env), helpers, body_san, flows, seen)
            returned_sources |= _scan_body(stmt.orelse, dict(env), helpers, set(sanitized), flows, seen)
            continue

        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            returned_sources |= _scan_body(stmt.body, env, helpers, sanitized, flows, seen)
            continue

        if isinstance(stmt, ast.Try):
            returned_sources |= _scan_body(stmt.body, env, helpers, sanitized, flows, seen)
            for h in stmt.handlers:
                returned_sources |= _scan_body(h.body, env, helpers, sanitized, flows, seen)
            continue

        # Check calls inside expression/assign/return for sinks & interprocedural helper sinks
        for node in ast.walk(stmt):
            if not isinstance(node, ast.Call):
                continue
            sink_kind, call_name, checked_arg = _classify_sink(node)
            if sink_kind is not None and checked_arg is not None:
                t_info, reason = _expr_taint(checked_arg, env, helpers, sanitized)
                if t_info is not None:
                    key = (sink_kind, node.lineno, call_name)
                    if key not in seen:
                        seen.add(key)
                        trace = [*t_info.trace, f"L{node.lineno}: sink {call_name}({reason})"]
                        flows.append(
                            {
                                "sink_kind": sink_kind,
                                "sink_call": call_name,
                                "sink_line": node.lineno,
                                "source_desc": t_info.source_desc,
                                "source_line": t_info.source_line,
                                "trace": trace,
                            }
                        )
            else:
                leaf = _dotted_name(node.func).rsplit(".", 1)[-1]
                helper = helpers.get(leaf)
                if helper is not None and helper.sink_params:
                    for p_idx, s_kind, s_call, s_line in helper.sink_params:
                        if p_idx < len(node.args):
                            t_info, _ = _expr_taint(node.args[p_idx], env, helpers, sanitized)
                            if t_info is not None:
                                key = (s_kind, s_line, s_call)
                                if key not in seen:
                                    seen.add(key)
                                    trace = [
                                        *t_info.trace,
                                        f"L{node.lineno}: passed to helper {helper.name}()",
                                        f"L{s_line}: sink {s_call}()",
                                    ]
                                    flows.append(
                                        {
                                            "sink_kind": s_kind,
                                            "sink_call": s_call,
                                            "sink_line": s_line,
                                            "source_desc": t_info.source_desc,
                                            "source_line": t_info.source_line,
                                            "trace": trace,
                                        }
                                    )

        # Propagate assignments
        if isinstance(stmt, ast.Assign):
            t_info, reason = _expr_taint(stmt.value, env, helpers, sanitized)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    if t_info is not None:
                        sanitized.discard(tgt.id)
                        env[tgt.id] = _TaintInfo(
                            source_desc=t_info.source_desc,
                            source_line=t_info.source_line,
                            trace=[*t_info.trace, f"L{stmt.lineno}: assigned to '{tgt.id}' ({reason})"],
                        )
                    else:
                        env.pop(tgt.id, None)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            t_info, reason = _expr_taint(stmt.value, env, helpers, sanitized)
            if t_info is not None:
                sanitized.discard(stmt.target.id)
                env[stmt.target.id] = _TaintInfo(
                    source_desc=t_info.source_desc,
                    source_line=t_info.source_line,
                    trace=[*t_info.trace, f"L{stmt.lineno}: assigned to '{stmt.target.id}' ({reason})"],
                )
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            t_info, _ = _expr_taint(stmt.value, env, helpers, sanitized)
            if t_info is not None:
                returned_sources.add(t_info.source_desc)

    return returned_sources


def _build_helper_summaries(tree: ast.Module) -> dict[str, _HelperSummary]:
    """Summarize single-file functions: which parameters flow to return or sinks."""
    summaries: dict[str, _HelperSummary] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if _has_route_decorator(node) or _has_tool_decorator(node):
            continue
        params = _raw_param_names(node)
        if not params:
            continue
        summary = _HelperSummary(name=node.name, params=params)
        for idx, pname in enumerate(params):
            probe_env = {pname: _TaintInfo(source_desc=f"__param_{idx}", source_line=node.lineno)}
            dummy_flows: list[dict[str, Any]] = []
            ret = _scan_body(node.body, probe_env, {}, set(), dummy_flows, set())
            if f"__param_{idx}" in ret:
                summary.return_taints_from.add(idx)
            for df in dummy_flows:
                summary.sink_params.append(
                    (idx, str(df["sink_kind"]), str(df["sink_call"]), int(df["sink_line"]))
                )
        if summary.return_taints_from or summary.sink_params:
            summaries[node.name] = summary
    return summaries


def analyze_python_taint(tree: ast.Module, rel_path: str) -> list[dict[str, Any]]:
    """Run intra- and single-file interprocedural taint analysis on a Python AST."""
    helpers = _build_helper_summaries(tree)
    flows: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        env: dict[str, _TaintInfo] = {}
        if _has_tool_decorator(node):
            for pname in _func_param_names(node):
                env[pname] = _TaintInfo(
                    source_desc=f"param '{pname}' in @tool {node.name}",
                    source_line=node.lineno,
                    trace=[f"L{node.lineno}: source param '{pname}' in @tool {node.name} ({rel_path})"],
                )
        elif _has_route_decorator(node):
            for pname in _func_param_names(node):
                env[pname] = _TaintInfo(
                    source_desc=f"request param '{pname}' in route {node.name}",
                    source_line=node.lineno,
                    trace=[f"L{node.lineno}: source param '{pname}' in route {node.name} ({rel_path})"],
                )
        _scan_body(node.body, env, helpers, set(), flows, seen)

    # Also scan top-level module statements (scripts using input(), request.json, LLM output).
    top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if top_stmts:
        _scan_body(top_stmts, {}, helpers, set(), flows, seen)

    return flows
