"""Offline Kustomize overlay resolver (strategic merge, JSON6902, images, secretGenerator)."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath
from infera.parsers.secrets_entropy import _is_placeholder_or_ref

_AI_IMAGE_TOKENS = (
    "vllm",
    "ollama",
    "tgi",
    "text-generation",
    "triton",
    "ray",
    "litellm",
    "qdrant",
    "milvus",
    "weaviate",
    "chroma",
    "mlflow",
    "open-webui",
    "openwebui",
    "llm",
    "agent",
    "rag",
    "torch",
    "cuda",
)


def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        elif (
            k == "containers"
            and isinstance(v, list)
            and isinstance(out.get(k), list)
        ):
            merged_c = copy.deepcopy(out[k])
            for pc in v:
                if not isinstance(pc, dict):
                    continue
                pname = pc.get("name")
                idx = next((i for i, bc in enumerate(merged_c) if isinstance(bc, dict) and bc.get("name") == pname), None)
                if idx is not None:
                    merged_c[idx] = _deep_merge(merged_c[idx], pc)
                else:
                    merged_c.append(copy.deepcopy(pc))
            out[k] = merged_c
        else:
            out[k] = copy.deepcopy(v)
    return out


def _apply_json6902(doc: dict[str, Any], ops: list[dict[str, Any]]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    for op_item in ops:
        op = str(op_item.get("op", "")).lower()
        raw_path = str(op_item.get("path", "")).lstrip("/")
        if not raw_path:
            continue
        parts = [p.replace("~1", "/").replace("~0", "~") for p in raw_path.split("/")]
        parent: Any = out
        for tok in parts[:-1]:
            if isinstance(parent, dict):
                if tok not in parent:
                    if op in {"add", "replace"}:
                        parent[tok] = {}
                    else:
                        parent = None
                        break
                parent = parent[tok]
            elif isinstance(parent, list) and tok.isdigit():
                idx = int(tok)
                if 0 <= idx < len(parent):
                    parent = parent[idx]
                else:
                    parent = None
                    break
            else:
                parent = None
                break
        if parent is None:
            continue
        leaf = parts[-1]
        if isinstance(parent, dict):
            if op in {"add", "replace"}:
                parent[leaf] = copy.deepcopy(op_item.get("value"))
            elif op == "remove":
                parent.pop(leaf, None)
        elif isinstance(parent, list) and leaf.isdigit():
            idx = int(leaf)
            if op == "replace" and 0 <= idx < len(parent):
                parent[idx] = copy.deepcopy(op_item.get("value"))
            elif op == "remove" and 0 <= idx < len(parent):
                parent.pop(idx)
            elif op == "add":
                parent.insert(min(idx, len(parent)), copy.deepcopy(op_item.get("value")))
    return out


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else []


def _extract_security_snapshot(doc: dict[str, Any]) -> dict[str, Any]:
    spec = _as_dict(doc.get("spec"))
    tmpl = _as_dict(spec.get("template"))
    pod_spec = _as_dict(tmpl.get("spec")) or spec
    pod_sc = _as_dict(pod_spec.get("securityContext"))
    containers = _as_list(pod_spec.get("containers"))
    priv = False
    run_as_root = pod_sc.get("runAsUser") == 0
    ro_false = False
    has_limits = False
    for c in containers:
        if not isinstance(c, dict):
            continue
        sc = _as_dict(c.get("securityContext"))
        if sc.get("privileged") is True:
            priv = True
        if sc.get("runAsUser") == 0:
            run_as_root = True
        if sc.get("readOnlyRootFilesystem") is False:
            ro_false = True
        res = _as_dict(c.get("resources"))
        limits = _as_dict(res.get("limits"))
        if limits:
            has_limits = True
    return {
        "privileged": priv,
        "run_as_root": run_as_root,
        "host_network": pod_spec.get("hostNetwork") is True,
        "ro_false": ro_false,
        "has_limits": has_limits,
    }


def _load_yaml_docs(path: Path) -> list[dict[str, Any]]:
    try:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="ignore")))
    except (OSError, yaml.YAMLError):
        return []
    return [d for d in docs if isinstance(d, dict)]


def _doc_key(doc: dict[str, Any]) -> tuple[str, str]:
    kind = str(doc.get("kind", ""))
    meta = _as_dict(doc.get("metadata"))
    return (kind, str(meta.get("name", "")))


def _load_kustomize_resources(
    kfile: Path,
    visited: set[Path],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    resolved = kfile.resolve()
    if resolved in visited or not resolved.is_file():
        return ([], {})
    visited.add(resolved)
    docs = _load_yaml_docs(resolved)
    if not docs:
        return ([], {})
    kcfg = docs[0]
    base_dir = resolved.parent
    collected: list[dict[str, Any]] = []

    raw_resources = kcfg.get("resources") or kcfg.get("bases") or []
    if isinstance(raw_resources, list):
        for entry in raw_resources:
            target = (base_dir / str(entry)).resolve()
            if target.is_dir():
                for cand_name in ("kustomization.yaml", "kustomization.yml"):
                    cand = target / cand_name
                    if cand.is_file():
                        sub_docs, _ = _load_kustomize_resources(cand, visited)
                        collected.extend(sub_docs)
                        break
            elif target.is_file() and target.suffix.lower() in {".yaml", ".yml"}:
                collected.extend(_load_yaml_docs(target))
    return (collected, kcfg)


def _match_patch_target(doc: dict[str, Any], target: dict[str, Any]) -> bool:
    if target.get("kind") and str(target["kind"]) != str(doc.get("kind", "")):
        return False
    meta = _as_dict(doc.get("metadata"))
    return not (target.get("name") and str(target["name"]) != str(meta.get("name", "")))


def _doc_to_k8s_node(
    doc: dict[str, Any],
    rel_path: str,
    scope: str,
    overlay_name: str,
    ns_override: str,
) -> ResourceNode | None:
    kind = str(doc.get("kind", "")).lower()
    rtype_map = {
        "deployment": "k8s_deployment",
        "statefulset": "k8s_statefulset",
        "pod": "k8s_pod",
        "service": "k8s_service",
        "ingress": "k8s_ingress",
        "networkpolicy": "k8s_networkpolicy",
        "role": "k8s_role",
        "clusterrole": "k8s_clusterrole",
        "rolebinding": "k8s_rolebinding",
        "clusterrolebinding": "k8s_clusterrolebinding",
        "serviceaccount": "k8s_serviceaccount",
    }
    rtype = rtype_map.get(kind)
    if rtype is None:
        return None
    meta = _as_dict(doc.get("metadata"))
    name = str(meta.get("name", "unnamed"))
    ns = ns_override or str(meta.get("namespace", "default"))
    spec = _as_dict(doc.get("spec"))
    tmpl = _as_dict(spec.get("template"))
    pod_spec = _as_dict(tmpl.get("spec")) or spec
    containers = _as_list(pod_spec.get("containers"))
    addr = f"{doc.get('kind')}/{ns}/{name}"
    return ResourceNode(
        id=f"{scope}::{overlay_name}::{addr}",
        address=addr,
        resource_type=rtype,
        name=name,
        provider=CloudProvider.KUBERNETES,
        source=ResourceSource.KUSTOMIZE,
        attributes=doc,
        location=FileLocation(file_path=rel_path, start_line=1, end_line=1),
        metadata={
            "scope": scope,
            "namespace": ns,
            "kustomize_overlay": overlay_name,
            "containers": containers,
            "labels": _as_dict(meta.get("labels")),
        },
    )


class KustomizeParser(BaseParser):
    """Offline Kustomize overlay resolver detecting regressions, secrets, and image overrides."""

    def can_parse(self, path: Path) -> bool:
        return path.name.lower() in {"kustomization.yaml", "kustomization.yml"}

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        base_docs, kcfg = _load_kustomize_resources(path, set())
        if not kcfg:
            return []

        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        overlay_name = path.parent.name or "overlay"
        ns_override = str(kcfg.get("namespace", "")).strip()

        base_by_key: dict[tuple[str, str], dict[str, Any]] = {
            _doc_key(d): copy.deepcopy(d) for d in base_docs
        }
        merged_docs: list[dict[str, Any]] = [copy.deepcopy(d) for d in base_docs]

        # Apply patchesStrategicMerge & patches
        patch_entries: list[Any] = []
        if isinstance(kcfg.get("patchesStrategicMerge"), list):
            patch_entries.extend(kcfg["patchesStrategicMerge"])
        if isinstance(kcfg.get("patches"), list):
            patch_entries.extend(kcfg["patches"])

        for pe in patch_entries:
            if isinstance(pe, str):
                pfile = (path.parent / pe).resolve()
                for pdoc in _load_yaml_docs(pfile):
                    pkey = _doc_key(pdoc)
                    for i, md in enumerate(merged_docs):
                        if _doc_key(md) == pkey:
                            merged_docs[i] = _deep_merge(md, pdoc)
            elif isinstance(pe, dict):
                target = _as_dict(pe.get("target"))
                raw_patch = pe.get("patch")
                if isinstance(raw_patch, str):
                    loaded = yaml.safe_load(raw_patch)
                elif isinstance(pe.get("path"), str):
                    loaded = yaml.safe_load((path.parent / str(pe["path"])).read_text(encoding="utf-8", errors="ignore"))
                else:
                    loaded = None
                if isinstance(loaded, list):
                    for i, md in enumerate(merged_docs):
                        if _match_patch_target(md, target):
                            merged_docs[i] = _apply_json6902(md, loaded)
                elif isinstance(loaded, dict):
                    for i, md in enumerate(merged_docs):
                        if (target and _match_patch_target(md, target)) or (not target and _doc_key(md) == _doc_key(loaded)):
                            merged_docs[i] = _deep_merge(md, loaded)

        # Diff base vs merged for security regressions
        regressions: list[str] = []
        for md in merged_docs:
            key = _doc_key(md)
            base_doc = base_by_key.get(key)
            if base_doc is None:
                continue
            b_snap = _extract_security_snapshot(base_doc)
            m_snap = _extract_security_snapshot(md)
            label = f"{key[0]}/{key[1]}"
            if m_snap["privileged"] and not b_snap["privileged"]:
                regressions.append(f"{label}: overlay enables privileged: true")
            if m_snap["run_as_root"] and not b_snap["run_as_root"]:
                regressions.append(f"{label}: overlay sets runAsUser: 0")
            if m_snap["host_network"] and not b_snap["host_network"]:
                regressions.append(f"{label}: overlay enables hostNetwork: true")
            if m_snap["ro_false"] and not b_snap["ro_false"]:
                regressions.append(f"{label}: overlay disables readOnlyRootFilesystem")
            if b_snap["has_limits"] and not m_snap["has_limits"]:
                regressions.append(f"{label}: overlay strips container resources.limits")

        # Check secretGenerator plaintext literals / env files
        plaintext_secrets: list[str] = []
        if isinstance(kcfg.get("secretGenerator"), list):
            for sg in kcfg["secretGenerator"]:
                if not isinstance(sg, dict):
                    continue
                sname = str(sg.get("name", "secret"))
                for lit in sg.get("literals", []) if isinstance(sg.get("literals"), list) else []:
                    if "=" in str(lit):
                        k, v = str(lit).split("=", 1)
                        if v.strip() and not _is_placeholder_or_ref(v.strip()):
                            plaintext_secrets.append(f"secretGenerator '{sname}' literal {k} embeds plaintext value")
                for env_ref in sg.get("envs", []) if isinstance(sg.get("envs"), list) else []:
                    epath = (path.parent / str(env_ref)).resolve()
                    if epath.is_file():
                        for ln in epath.read_text(encoding="utf-8", errors="ignore").splitlines():
                            s = ln.strip()
                            if not s or s.startswith("#") or "=" not in s:
                                continue
                            k, v = s.split("=", 1)
                            if v.strip() and not _is_placeholder_or_ref(v.strip()):
                                plaintext_secrets.append(f"secretGenerator '{sname}' env file '{env_ref}' key {k}")

        # Check images transformer overriding to :latest on AI/ML images
        unpinned_overrides: list[str] = []
        if isinstance(kcfg.get("images"), list):
            for im in kcfg["images"]:
                if not isinstance(im, dict):
                    continue
                iname = str(im.get("name", "")).lower()
                new_name = str(im.get("newName", iname)).lower()
                new_tag = str(im.get("newTag", "")).strip().lower()
                if new_tag in {"latest", "main", "edge"} and any(
                    tok in f"{iname} {new_name}" for tok in _AI_IMAGE_TOKENS
                ):
                    unpinned_overrides.append(f"{im.get('name')} overridden to mutable tag :{new_tag}")

        nodes_out: list[ResourceNode] = []
        overlay_addr = f"kustomize_overlay.{overlay_name}"
        overlay_node = ResourceNode(
            id=f"{scope}::{overlay_addr}",
            address=overlay_addr,
            resource_type="kustomize_overlay",
            name=overlay_name,
            provider=CloudProvider.KUBERNETES,
            source=ResourceSource.KUSTOMIZE,
            attributes={
                "namespace": ns_override,
                "security_regressions": regressions,
                "plaintext_secrets": plaintext_secrets,
                "unpinned_image_overrides": unpinned_overrides,
                "merged_resource_count": len(merged_docs),
            },
            location=FileLocation(file_path=rel_path, start_line=1, end_line=1),
            metadata={"scope": scope, "kustomize_overlay": overlay_name},
        )
        nodes_out.append(overlay_node)

        for md in merged_docs:
            kn = _doc_to_k8s_node(md, rel_path, scope, overlay_name, ns_override)
            if kn is not None:
                nodes_out.append(kn)

        return nodes_out
