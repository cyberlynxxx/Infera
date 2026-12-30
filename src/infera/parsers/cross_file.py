"""Cross-file Python AST & TypeScript/JS symbol, taint, and shared-secret linker (stdlib only)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import make_scope, to_posix_relpath
from infera.parsers.secrets_entropy import _is_placeholder_or_ref

_SKIP_DIR_PARTS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"})

_PY_SSRF_SINKS = frozenset(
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
        "urllib.request.urlopen",
        "urlopen",
    }
)
_PY_RCE_SINKS = frozenset(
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
    }
)
_PY_SQLI_SINKS = frozenset({"cursor.execute", "cur.execute", "session.execute", "conn.execute", "db.execute"})
_PY_SANITIZERS = frozenset({"shlex.quote", "ast.literal_eval", "urllib.parse.quote", "int", "float"})
_ROUTE_LEAVES = frozenset({"get", "post", "put", "delete", "patch", "route", "tool"})
_SECRET_NAME_RE = re.compile(
    r"(?:OPENAI|ANTHROPIC|PINECONE|QDRANT|WEAVIATE|MILVUS|HF|HUGGINGFACE|GEMINI|AZURE_OPENAI|COHERE|API|VECTOR|LLM).*(?:KEY|TOKEN|SECRET)|^(?:API_KEY|SECRET_KEY|AUTH_TOKEN)$",
    re.I,
)
_TS_IMPORT_RE = re.compile(
    r"""import\s+(?:\{([^}]+)\}|([A-Za-z_]\w*))\s+from\s+['"](\.[^'"]+)['"]"""
)
_TS_EXPORT_FN_RE = re.compile(
    r"""export\s+(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{([^}]{0,1200})\}""",
    re.S,
)
_TS_CONST_SECRET_RE = re.compile(
    r"""export\s+const\s+([A-Za-z_]\w*)\s*=\s*['"]([^'"]{12,})['"]"""
)
_TS_SINK_RE = re.compile(
    r"""\b(?:fetch|axios\.(?:get|post|put)|child_process\.(?:exec|execSync|spawn)|(?:^|[^\w.$])(?:execSync|exec|spawn)\s*\(|\.query\s*\()"""
)


@dataclass
class ExportedSinkFunc:
    module_key: str
    file_path: str
    rel_path: str
    name: str
    param_names: list[str]
    tainted_params: dict[int, tuple[str, str, int]] = field(default_factory=dict)  # param_idx -> (sink_kind, sink_name, sink_line)
    def_line: int = 1
    lang: str = "python"


@dataclass
class SharedSecretExport:
    module_key: str
    file_path: str
    rel_path: str
    var_name: str
    preview: str
    line: int
    lang: str = "python"


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _expr_uses_name(node: ast.AST, target: str) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            fn = _dotted(child.func)
            if fn in _PY_SANITIZERS:
                return False
        if isinstance(child, ast.Name) and child.id == target:
            return True
    return False


def _py_sink_kind(call_name: str) -> str | None:
    if call_name in _PY_SSRF_SINKS:
        return "SSRF"
    if call_name in _PY_RCE_SINKS:
        return "RCE"
    if call_name in _PY_SQLI_SINKS:
        return "SQLi"
    return None


def _has_entry_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        tgt = dec.func if isinstance(dec, ast.Call) else dec
        leaf = _dotted(tgt).rsplit(".", 1)[-1].lower()
        if leaf in _ROUTE_LEAVES:
            return True
    return False


def _index_python_file(
    fpath: Path,
    rel_path: str,
    mod_key: str,
) -> tuple[ast.Module | None, list[ExportedSinkFunc], list[SharedSecretExport]]:
    try:
        src = fpath.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src, filename=rel_path)
    except (OSError, SyntaxError):
        return (None, [], [])

    sinks: list[ExportedSinkFunc] = []
    secrets_out: list[SharedSecretExport] = []

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            params = [a.arg for a in node.args.posonlyargs] + [a.arg for a in node.args.args]
            params = [p for p in params if p not in {"self", "cls"}]
            if not params:
                continue
            tainted_map: dict[int, tuple[str, str, int]] = {}
            # Simple intra-function propagation: var <- param
            param_alias: dict[str, int] = {p: idx for idx, p in enumerate(params)}
            for stmt in ast.walk(node):
                if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.AST):
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            for src_name, p_idx in list(param_alias.items()):
                                if _expr_uses_name(stmt.value, src_name):
                                    param_alias[t.id] = p_idx
                                    break
                if isinstance(stmt, ast.Call):
                    cname = _dotted(stmt.func)
                    skind = _py_sink_kind(cname)
                    if skind is None:
                        continue
                    for arg in [*stmt.args, *(kw.value for kw in stmt.keywords)]:
                        for src_name, p_idx in param_alias.items():
                            if _expr_uses_name(arg, src_name) and p_idx not in tainted_map:
                                tainted_map[p_idx] = (skind, cname, stmt.lineno)
            if tainted_map:
                sinks.append(
                    ExportedSinkFunc(
                        module_key=mod_key,
                        file_path=str(fpath),
                        rel_path=rel_path,
                        name=node.name,
                        param_names=params,
                        tainted_params=tainted_map,
                        def_line=node.lineno,
                        lang="python",
                    )
                )

        elif (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            val = node.value.value
            if len(val) >= 12 and not _is_placeholder_or_ref(val):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and _SECRET_NAME_RE.search(tgt.id):
                        secrets_out.append(
                            SharedSecretExport(
                                module_key=mod_key,
                                file_path=str(fpath),
                                rel_path=rel_path,
                                var_name=tgt.id,
                                preview=f"{val[:6]}...",
                                line=node.lineno,
                                lang="python",
                            )
                        )

    return (tree, sinks, secrets_out)


def _index_ts_file(
    fpath: Path,
    rel_path: str,
    mod_key: str,
) -> tuple[str, list[ExportedSinkFunc], list[SharedSecretExport]]:
    try:
        src = fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ("", [], [])

    sinks: list[ExportedSinkFunc] = []
    secrets_out: list[SharedSecretExport] = []

    for m in _TS_EXPORT_FN_RE.finditer(src):
        fn_name = m.group(1)
        raw_params = m.group(2)
        body = m.group(3)
        params = [p.split(":", 1)[0].split("=", 1)[0].strip() for p in raw_params.split(",") if p.strip()]
        sm = _TS_SINK_RE.search(body)
        if not params or sm is None:
            continue
        tainted_map: dict[int, tuple[str, str, int]] = {}
        sink_tok = sm.group(0).strip().rstrip("(")
        sink_line = src.count("\n", 0, m.start(3) + sm.start()) + 1
        kind = "RCE" if "exec" in sink_tok or "spawn" in sink_tok else ("SQLi" if "query" in sink_tok else "SSRF")
        for idx, pname in enumerate(params):
            if re.search(rf"\b{re.escape(pname)}\b", body):
                tainted_map[idx] = (kind, sink_tok, sink_line)
        if tainted_map:
            def_line = src.count("\n", 0, m.start()) + 1
            sinks.append(
                ExportedSinkFunc(
                    module_key=mod_key,
                    file_path=str(fpath),
                    rel_path=rel_path,
                    name=fn_name,
                    param_names=params,
                    tainted_params=tainted_map,
                    def_line=def_line,
                    lang="typescript",
                )
            )

    for cm in _TS_CONST_SECRET_RE.finditer(src):
        vname, val = cm.group(1), cm.group(2)
        if _SECRET_NAME_RE.search(vname) and not _is_placeholder_or_ref(val):
            secrets_out.append(
                SharedSecretExport(
                    module_key=mod_key,
                    file_path=str(fpath),
                    rel_path=rel_path,
                    var_name=vname,
                    preview=f"{val[:6]}...",
                    line=src.count("\n", 0, cm.start()) + 1,
                    lang="typescript",
                )
            )

    return (src, sinks, secrets_out)


def _mod_stem(rel_path: str) -> str:
    return Path(rel_path).with_suffix("").as_posix().split("/")[-1]


def analyze_cross_file_flows(
    work_items: list[tuple[Path, Path, str, str]],
) -> list[ResourceNode]:
    """Workspace-level cross-file taint and shared-secret config linker."""
    py_items: list[tuple[Path, Path, str, str, str]] = []
    ts_items: list[tuple[Path, Path, str, str, str]] = []

    for fpath, root_dir, repo_label, prefix in work_items:
        if any(p in _SKIP_DIR_PARTS for p in fpath.parts):
            continue
        suf = fpath.suffix.lower()
        if suf not in {".py", ".ts", ".tsx", ".js", ".mjs"}:
            continue
        rel = to_posix_relpath(fpath, root_dir)
        display_rel = f"{prefix}/{rel}" if prefix else rel
        if suf == ".py":
            py_items.append((fpath, root_dir, repo_label, prefix, display_rel))
        else:
            ts_items.append((fpath, root_dir, repo_label, prefix, display_rel))

    if len(py_items) + len(ts_items) < 2:
        return []

    py_trees: dict[str, tuple[ast.Module, str, str]] = {}  # display_rel -> (tree, scope, repo_label)
    ts_srcs: dict[str, tuple[str, str, str]] = {}
    sinks_by_key: dict[tuple[str, str], ExportedSinkFunc] = {}  # (scope, func_name) -> sink
    sinks_by_mod: dict[tuple[str, str, str], ExportedSinkFunc] = {}  # (scope, mod_stem, func_name) -> sink
    secrets_by_mod: dict[tuple[str, str], list[SharedSecretExport]] = {}  # (scope, mod_stem) -> secrets

    for fpath, _root, repo_label, _prefix, display_rel in py_items:
        scope = make_scope(display_rel)
        mkey = _mod_stem(display_rel)
        tree, sinks, sec_list = _index_python_file(fpath, display_rel, mkey)
        if tree is not None:
            py_trees[display_rel] = (tree, scope, repo_label)
        for s in sinks:
            sinks_by_key[(scope, s.name)] = s
            sinks_by_mod[(scope, mkey, s.name)] = s
        if sec_list:
            secrets_by_mod.setdefault((scope, mkey), []).extend(sec_list)

    for fpath, _root, repo_label, _prefix, display_rel in ts_items:
        scope = make_scope(display_rel)
        mkey = _mod_stem(display_rel)
        src, sinks, sec_list = _index_ts_file(fpath, display_rel, mkey)
        if src:
            ts_srcs[display_rel] = (src, scope, repo_label)
        for s in sinks:
            sinks_by_key[(scope, s.name)] = s
            sinks_by_mod[(scope, mkey, s.name)] = s
        if sec_list:
            secrets_by_mod.setdefault((scope, mkey), []).extend(sec_list)

    if not sinks_by_mod and not secrets_by_mod:
        return []

    nodes_out: list[ResourceNode] = []
    seen_ids: set[str] = set()

    # Trace Python callers -> imported helper sinks & shared secret configs
    for display_rel, (tree, scope, repo_label) in sorted(py_trees.items()):
        imported_funcs: dict[str, str] = {}  # local_name -> (mod_stem, orig_name) encoded as "mod:orig"
        imported_modules: dict[str, str] = {}  # alias -> mod_stem

        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module:
                mstem = node.module.split(".")[-1]
                for alias in node.names:
                    local = alias.asname or alias.name
                    imported_funcs[local] = f"{mstem}:{alias.name}"
                    if (scope, mstem) in secrets_by_mod:
                        for sec in secrets_by_mod[(scope, mstem)]:
                            if sec.var_name == alias.name or alias.name == "*":
                                nid = f"{scope}::cross_file_secret_config.{_mod_stem(display_rel)}_{sec.var_name}"
                                if nid not in seen_ids:
                                    seen_ids.add(nid)
                                    nodes_out.append(
                                        ResourceNode(
                                            id=nid,
                                            address=f"cross_file_secret_config.{_mod_stem(display_rel)}_{sec.var_name}",
                                            resource_type="cross_file_secret_config",
                                            name=f"{_mod_stem(display_rel)}<-{sec.var_name}",
                                            provider=CloudProvider.PYTHON,
                                            source=ResourceSource.CROSS_FILE,
                                            attributes={
                                                "consumer_file": display_rel,
                                                "consumer_line": node.lineno,
                                                "source_file": sec.rel_path,
                                                "source_line": sec.line,
                                                "secret_name": sec.var_name,
                                                "preview": sec.preview,
                                                "is_exposed_consumer": _is_python_exposed_file(tree),
                                            },
                                            location=FileLocation(
                                                file_path=display_rel,
                                                start_line=node.lineno,
                                                end_line=node.lineno,
                                            ),
                                            repo_root=repo_label,
                                            metadata={
                                                "scope": scope,
                                                "taint_trace": [
                                                    f"{sec.rel_path}:{sec.line} (exports {sec.var_name}={sec.preview})",
                                                    f"{display_rel}:{node.lineno} (imports {sec.var_name})",
                                                ],
                                            },
                                        )
                                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    mstem = alias.name.split(".")[-1]
                    imported_modules[alias.asname or mstem] = mstem
                    if (scope, mstem) in secrets_by_mod:
                        for sec in secrets_by_mod[(scope, mstem)]:
                            nid = f"{scope}::cross_file_secret_config.{_mod_stem(display_rel)}_{sec.var_name}"
                            if nid not in seen_ids:
                                seen_ids.add(nid)
                                nodes_out.append(
                                    ResourceNode(
                                        id=nid,
                                        address=f"cross_file_secret_config.{_mod_stem(display_rel)}_{sec.var_name}",
                                        resource_type="cross_file_secret_config",
                                        name=f"{_mod_stem(display_rel)}<-{sec.var_name}",
                                        provider=CloudProvider.PYTHON,
                                        source=ResourceSource.CROSS_FILE,
                                        attributes={
                                            "consumer_file": display_rel,
                                            "consumer_line": node.lineno,
                                            "source_file": sec.rel_path,
                                            "source_line": sec.line,
                                            "secret_name": sec.var_name,
                                            "preview": sec.preview,
                                            "is_exposed_consumer": _is_python_exposed_file(tree),
                                        },
                                        location=FileLocation(
                                            file_path=display_rel,
                                            start_line=node.lineno,
                                            end_line=node.lineno,
                                        ),
                                        repo_root=repo_label,
                                        metadata={
                                            "scope": scope,
                                            "taint_trace": [
                                                f"{sec.rel_path}:{sec.line} (exports {sec.var_name}={sec.preview})",
                                                f"{display_rel}:{node.lineno} (imports {mstem})",
                                            ],
                                        },
                                    )
                                )

        if not imported_funcs and not imported_modules:
            continue

        # Walk functions looking for route/tool handlers or tainted calls into imported helpers
        for fn in tree.body:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            is_entry = _has_entry_decorator(fn)
            tainted_vars: dict[str, tuple[int, str]] = {}
            if is_entry:
                for arg in [*fn.args.posonlyargs, *fn.args.args]:
                    if arg.arg not in {"self", "cls", "request", "db", "session"}:
                        tainted_vars[arg.arg] = (fn.lineno, f"handler param '{arg.arg}'")

            for stmt in ast.walk(fn):
                if isinstance(stmt, ast.Assign):
                    val_str = _dotted(stmt.value) if isinstance(stmt.value, (ast.Attribute, ast.Call)) else ""
                    if isinstance(stmt.value, ast.Call):
                        c_name = _dotted(stmt.value.func)
                        if c_name in {"input", "request.get_json", "Body", "Query"}:
                            for t in stmt.targets:
                                if isinstance(t, ast.Name):
                                    tainted_vars[t.id] = (stmt.lineno, f"source {c_name}()")
                    elif val_str in {"request.json", "request.args", "request.form", "request.data"}:
                        for t in stmt.targets:
                            if isinstance(t, ast.Name):
                                tainted_vars[t.id] = (stmt.lineno, f"source {val_str}")
                    else:
                        for t in stmt.targets:
                            if isinstance(t, ast.Name):
                                for tv, meta in list(tainted_vars.items()):
                                    if _expr_uses_name(stmt.value, tv):
                                        tainted_vars[t.id] = meta
                                        break

            for stmt in ast.walk(fn):
                if not isinstance(stmt, ast.Call):
                    continue
                sink_obj: ExportedSinkFunc | None = None
                cname = _dotted(stmt.func)
                if cname in imported_funcs:
                    mstem, orig = imported_funcs[cname].split(":", 1)
                    sink_obj = sinks_by_mod.get((scope, mstem, orig))
                elif "." in cname:
                    mod_alias, orig = cname.split(".", 1)
                    mstem = imported_modules.get(mod_alias, "")
                    if mstem:
                        sink_obj = sinks_by_mod.get((scope, mstem, orig))
                if sink_obj is None or sink_obj.rel_path == display_rel:
                    continue

                for p_idx, (skind, sname, sline) in sink_obj.tainted_params.items():
                    if p_idx >= len(stmt.args):
                        continue
                    call_arg = stmt.args[p_idx]
                    hit_var = next(
                        ((tv, info) for tv, info in tainted_vars.items() if _expr_uses_name(call_arg, tv)),
                        None,
                    )
                    if hit_var is None:
                        continue
                    _tv, (src_line, src_desc) = hit_var
                    addr = f"cross_file_taint.{_mod_stem(display_rel)}_{sink_obj.name}_{stmt.lineno}"
                    nid = f"{scope}::{addr}"
                    if nid in seen_ids:
                        continue
                    seen_ids.add(nid)
                    trace = [
                        f"{display_rel}:{src_line} ({src_desc})",
                        f"{display_rel}:{stmt.lineno} (calls {sink_obj.module_key}.{sink_obj.name})",
                        f"{sink_obj.rel_path}:{sink_obj.def_line} (def {sink_obj.name})",
                        f"{sink_obj.rel_path}:{sline} ({skind} sink {sname})",
                    ]
                    nodes_out.append(
                        ResourceNode(
                            id=nid,
                            address=addr,
                            resource_type="cross_file_taint",
                            name=f"{fn.name}->{sink_obj.name}",
                            provider=CloudProvider.PYTHON,
                            source=ResourceSource.CROSS_FILE,
                            attributes={
                                "sink_kind": skind,
                                "sink_name": sname,
                                "caller_file": display_rel,
                                "caller_line": stmt.lineno,
                                "caller_func": fn.name,
                                "callee_file": sink_obj.rel_path,
                                "callee_func": sink_obj.name,
                                "callee_line": sline,
                                "taint_trace": trace,
                            },
                            location=FileLocation(
                                file_path=display_rel,
                                start_line=stmt.lineno,
                                end_line=stmt.lineno,
                            ),
                            repo_root=repo_label,
                            metadata={"scope": scope},
                        )
                    )

    # Trace TS/JS callers -> imported helper sinks & shared secret configs
    for display_rel, (src, scope, repo_label) in sorted(ts_srcs.items()):
        for im in _TS_IMPORT_RE.finditer(src):
            names_raw = im.group(1) or im.group(2) or ""
            rel_mod = im.group(3)
            mstem = rel_mod.rsplit("/", 1)[-1].replace(".ts", "").replace(".js", "")
            names = [n.split(" as ")[0].strip() for n in names_raw.split(",") if n.strip()]
            im_line = src.count("\n", 0, im.start()) + 1
            for sec in secrets_by_mod.get((scope, mstem), []):
                if sec.var_name in names:
                    addr = f"cross_file_secret_config.{_mod_stem(display_rel)}_{sec.var_name}"
                    nid = f"{scope}::{addr}"
                    if nid not in seen_ids:
                        seen_ids.add(nid)
                        nodes_out.append(
                            ResourceNode(
                                id=nid,
                                address=addr,
                                resource_type="cross_file_secret_config",
                                name=f"{_mod_stem(display_rel)}<-{sec.var_name}",
                                provider=CloudProvider.TYPESCRIPT,
                                source=ResourceSource.CROSS_FILE,
                                attributes={
                                    "consumer_file": display_rel,
                                    "consumer_line": im_line,
                                    "source_file": sec.rel_path,
                                    "source_line": sec.line,
                                    "secret_name": sec.var_name,
                                    "preview": sec.preview,
                                    "is_exposed_consumer": bool(
                                        re.search(r"\b(app\.(?:get|post)|export\s+async\s+function\s+(?:GET|POST)|NextResponse|req\.)", src)
                                    ),
                                },
                                location=FileLocation(file_path=display_rel, start_line=im_line, end_line=im_line),
                                repo_root=repo_label,
                                metadata={
                                    "scope": scope,
                                    "taint_trace": [
                                        f"{sec.rel_path}:{sec.line} (exports {sec.var_name}={sec.preview})",
                                        f"{display_rel}:{im_line} (imports {sec.var_name})",
                                    ],
                                },
                            )
                        )
            for fname in names:
                sink_obj = sinks_by_mod.get((scope, mstem, fname))
                if sink_obj is None or sink_obj.rel_path == display_rel:
                    continue
                cm = re.search(rf"\b{re.escape(fname)}\s*\(([^)]+)\)", src)
                if cm is None:
                    continue
                arg_txt = cm.group(1)
                if not re.search(r"\b(req\.|request\.|body|query|params|input|user|prompt)", arg_txt, re.I):
                    continue
                call_line = src.count("\n", 0, cm.start()) + 1
                for skind, sname, sline in sink_obj.tainted_params.values():
                    addr = f"cross_file_taint.{_mod_stem(display_rel)}_{sink_obj.name}_{call_line}"
                    nid = f"{scope}::{addr}"
                    if nid in seen_ids:
                        continue
                    seen_ids.add(nid)
                    trace = [
                        f"{display_rel}:{call_line} (untrusted request/tool input)",
                        f"{display_rel}:{call_line} (calls {sink_obj.module_key}.{sink_obj.name})",
                        f"{sink_obj.rel_path}:{sink_obj.def_line} (export {sink_obj.name})",
                        f"{sink_obj.rel_path}:{sline} ({skind} sink {sname})",
                    ]
                    nodes_out.append(
                        ResourceNode(
                            id=nid,
                            address=addr,
                            resource_type="cross_file_taint",
                            name=f"{_mod_stem(display_rel)}->{sink_obj.name}",
                            provider=CloudProvider.TYPESCRIPT,
                            source=ResourceSource.CROSS_FILE,
                            attributes={
                                "sink_kind": skind,
                                "sink_name": sname,
                                "caller_file": display_rel,
                                "caller_line": call_line,
                                "callee_file": sink_obj.rel_path,
                                "callee_func": sink_obj.name,
                                "callee_line": sline,
                                "taint_trace": trace,
                            },
                            location=FileLocation(file_path=display_rel, start_line=call_line, end_line=call_line),
                            repo_root=repo_label,
                            metadata={"scope": scope},
                        )
                    )
                    break

    return nodes_out


def _is_python_exposed_file(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _has_entry_decorator(node):
            return True
    return False
