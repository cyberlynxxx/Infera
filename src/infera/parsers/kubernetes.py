"""Multi-document Kubernetes YAML manifest parser."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import (
    BaseParser,
    load_yaml_documents_with_lines,
    make_scope,
    to_posix_relpath,
)


def _normalize_env_list(raw_env: Any) -> dict[str, dict[str, Any]]:
    """Normalize K8s container env entries while preserving secret/configMap ref info."""
    env_map: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_env, list):
        return env_map
    for item in raw_env:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        if not name:
            continue
        if "value" in item and item["value"] is not None:
            env_map[name] = {"value": str(item["value"]), "from_ref": False}
        elif "valueFrom" in item:
            env_map[name] = {"value": None, "from_ref": True, "valueFrom": item["valueFrom"]}
        else:
            env_map[name] = {"value": "", "from_ref": False}
    return env_map


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _extract_pod_spec(kind: str, doc: dict[str, Any]) -> dict[str, Any]:
    kind_lower = kind.lower()
    spec = _as_dict(doc.get("spec"))
    if kind_lower == "pod":
        return spec
    if kind_lower in {"deployment", "statefulset", "daemonset", "replicaset", "job"}:
        template = _as_dict(spec.get("template"))
        return _as_dict(template.get("spec"))
    if kind_lower == "cronjob":
        job_tpl = _as_dict(spec.get("jobTemplate"))
        job_spec = _as_dict(job_tpl.get("spec"))
        tpl = _as_dict(job_spec.get("template"))
        return _as_dict(tpl.get("spec"))
    return {}


def _extract_pod_labels(kind: str, doc: dict[str, Any]) -> dict[str, str]:
    kind_lower = kind.lower()
    meta = _as_dict(doc.get("metadata"))
    raw_labels: Any = meta.get("labels", {})
    if kind_lower in {"deployment", "statefulset", "daemonset", "replicaset", "job"}:
        spec = _as_dict(doc.get("spec"))
        template = _as_dict(spec.get("template"))
        tpl_meta = _as_dict(template.get("metadata"))
        if isinstance(tpl_meta.get("labels"), dict):
            raw_labels = tpl_meta["labels"]
    if not isinstance(raw_labels, dict):
        return {}
    return {str(k): str(v) for k, v in raw_labels.items()}


def _normalize_containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]]:
    containers: list[dict[str, Any]] = []
    for section in ("initContainers", "containers"):
        raw_list = pod_spec.get(section)
        if not isinstance(raw_list, list):
            continue
        for c in raw_list:
            if not isinstance(c, dict):
                continue
            ports: list[int] = []
            for p in c.get("ports", []) if isinstance(c.get("ports"), list) else []:
                if isinstance(p, dict) and isinstance(p.get("containerPort"), int):
                    ports.append(p["containerPort"])
            args = [str(a) for a in c.get("args", [])] if isinstance(c.get("args"), list) else []
            cmd = (
                [str(a) for a in c.get("command", [])]
                if isinstance(c.get("command"), list)
                else []
            )
            containers.append(
                {
                    "name": str(c.get("name", "")),
                    "image": str(c.get("image", "")),
                    "command": cmd,
                    "args": args,
                    "ports": ports,
                    "env": _normalize_env_list(c.get("env")),
                    "securityContext": (
                        c.get("securityContext")
                        if isinstance(c.get("securityContext"), dict)
                        else {}
                    ),
                    "volumeMounts": (
                        c.get("volumeMounts")
                        if isinstance(c.get("volumeMounts"), list)
                        else []
                    ),
                    "resources": (
                        c.get("resources")
                        if isinstance(c.get("resources"), dict)
                        else {}
                    ),
                    "is_init": section == "initContainers",
                }
            )
    return containers


class KubernetesParser(BaseParser):
    """Parses multi-document Kubernetes YAML manifests."""

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() not in {".yaml", ".yml"}:
            return False
        # Skip raw Helm chart templates; HelmParser renders them with values.yaml.
        if (
            path.parent.name.lower() == "templates"
            and (path.parent.parent / "Chart.yaml").is_file()
        ):
            return False
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            docs = load_yaml_documents_with_lines(text)
        except Exception:
            return False
        return any(
            isinstance(doc, dict) and "apiVersion" in doc and "kind" in doc
            for doc, _, _, _ in docs
        )

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        text = path.read_text(encoding="utf-8")
        docs = load_yaml_documents_with_lines(text)
        return self._parse_documents(docs, rel_path=rel_path, scope=scope, source=ResourceSource.KUBERNETES)

    def _parse_documents(
        self,
        docs: list[tuple[Any, int, int, dict[str, int]]],
        *,
        rel_path: str,
        scope: str,
        source: ResourceSource,
    ) -> list[ResourceNode]:
        nodes: list[ResourceNode] = []
        for doc, start_line, end_line, _ in docs:
            if not isinstance(doc, dict):
                continue
            if "apiVersion" not in doc or "kind" not in doc:
                continue

            kind = str(doc["kind"])
            raw_meta = _as_dict(doc.get("metadata"))
            name = str(raw_meta.get("name", "unnamed"))
            namespace = str(raw_meta.get("namespace", "default"))
            raw_annotations = raw_meta.get("annotations")
            annotations = (
                {str(k): str(v) for k, v in raw_annotations.items()}
                if isinstance(raw_annotations, dict)
                else {}
            )
            spec = _as_dict(doc.get("spec"))
            selector_raw = spec.get("selector")
            selector: dict[str, str] = {}
            if isinstance(selector_raw, dict):
                if isinstance(selector_raw.get("matchLabels"), dict):
                    selector = {
                        str(k): str(v) for k, v in selector_raw["matchLabels"].items()
                    }
                else:
                    selector = {
                        str(k): str(v)
                        for k, v in selector_raw.items()
                        if not isinstance(v, (dict, list))
                    }

            pod_spec = _extract_pod_spec(kind, doc)
            containers = _normalize_containers(pod_spec)
            volumes = (
                pod_spec.get("volumes")
                if isinstance(pod_spec.get("volumes"), list)
                else []
            )
            service_account_name = str(
                pod_spec.get("serviceAccountName")
                or pod_spec.get("serviceAccount")
                or ""
            )

            address = f"{kind}/{namespace}/{name}"
            references: list[str] = []
            if service_account_name:
                references.append(f"ServiceAccount/{namespace}/{service_account_name}")
            if kind.lower() == "ingress":
                for svc_name in _extract_ingress_services(spec):
                    ref = f"Service/{namespace}/{svc_name}"
                    if ref not in references:
                        references.append(ref)

            metadata: dict[str, Any] = {
                "scope": scope,
                "kind": kind,
                "api_version": str(doc["apiVersion"]),
                "namespace": namespace,
                "labels": _extract_pod_labels(kind, doc),
                "annotations": annotations,
                "selector": selector,
                "containers": containers,
                "volumes": volumes,
                "pod_security_context": (
                    pod_spec.get("securityContext")
                    if isinstance(pod_spec.get("securityContext"), dict)
                    else {}
                ),
                "host_network": bool(pod_spec.get("hostNetwork", False)),
                "service_account_name": service_account_name,
            }

            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type=f"k8s_{kind.lower()}",
                    name=name,
                    provider=CloudProvider.KUBERNETES,
                    source=source,
                    attributes=doc,
                    references=references,
                    location=FileLocation(
                        file_path=rel_path,
                        start_line=start_line,
                        end_line=end_line,
                    ),
                    metadata=metadata,
                )
            )

        return nodes


def _extract_ingress_services(spec: dict[str, Any]) -> list[str]:
    services: list[str] = []
    default_backend = spec.get("defaultBackend")
    if isinstance(default_backend, dict):
        svc = default_backend.get("service")
        if isinstance(svc, dict) and isinstance(svc.get("name"), str):
            services.append(svc["name"])
    rules = spec.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            http = rule.get("http")
            if not isinstance(http, dict):
                continue
            paths = http.get("paths")
            if not isinstance(paths, list):
                continue
            for path_entry in paths:
                if not isinstance(path_entry, dict):
                    continue
                backend = path_entry.get("backend")
                if not isinstance(backend, dict):
                    continue
                svc = backend.get("service")
                if isinstance(svc, dict) and isinstance(svc.get("name"), str):
                    name = svc["name"]
                    if name not in services:
                        services.append(name)
                elif isinstance(backend.get("serviceName"), str):
                    name = backend["serviceName"]
                    if name not in services:
                        services.append(name)
    return services
