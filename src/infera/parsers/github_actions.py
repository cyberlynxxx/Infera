"""GitHub Actions CI/CD workflow parser for AI & cloud supply-chain analysis."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import (
    BaseParser,
    load_yaml_documents_with_lines,
    make_scope,
    to_posix_relpath,
)

_OIDC_ROLE_ACTIONS = (
    "aws-actions/configure-aws-credentials",
    "google-github-actions/auth",
    "azure/login",
)

_ROLE_ARN_RE = re.compile(r"arn:aws[a-z-]*:iam::[0-9*]{12}:role/([A-Za-z0-9_+=,.@/-]+)")


def _is_workflow_path(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    for idx in range(len(parts) - 1):
        if parts[idx] == ".github" and parts[idx + 1] == "workflows":
            return True
    return False


def _extract_triggers(raw_on: Any) -> list[str]:
    if isinstance(raw_on, str):
        return [raw_on]
    if isinstance(raw_on, list):
        return [str(x) for x in raw_on]
    if isinstance(raw_on, dict):
        return [str(k) for k in raw_on]
    return []


def _normalize_env_dict(raw_env: Any) -> dict[str, str]:
    if not isinstance(raw_env, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in raw_env.items()}


def _find_step_lines(text: str) -> dict[str, int]:
    """Build lightweight line lookup for job ids and action/run snippets."""
    lines = text.splitlines()
    mapping: dict[str, int] = {}
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("- uses:") or stripped.startswith("uses:"):
            val = stripped.split(":", 1)[1].strip().strip('"').strip("'")
            mapping.setdefault(f"uses:{val}", idx)
        elif stripped.startswith("role-to-assume:"):
            val = stripped.split(":", 1)[1].strip().strip('"').strip("'")
            mapping.setdefault(f"role:{val}", idx)
    return mapping


def _extract_job_lines(text: str) -> dict[str, int]:
    loader = yaml.SafeLoader(text)
    job_lines: dict[str, int] = {}
    try:
        while loader.check_node():
            node = loader.get_node()
            if not isinstance(node, yaml.MappingNode):
                continue
            for key_node, val_node in node.value:
                if (
                    isinstance(key_node, yaml.ScalarNode)
                    and str(key_node.value) == "jobs"
                    and isinstance(val_node, yaml.MappingNode)
                ):
                    for job_key, _job_val in val_node.value:
                        if isinstance(job_key, yaml.ScalarNode):
                            job_lines[str(job_key.value)] = job_key.start_mark.line + 1
    except Exception:
        return {}
    finally:
        loader.dispose()
    return job_lines


class GitHubActionsParser(BaseParser):
    """Parses `.github/workflows/*.yml` and `.yaml` into ResourceNodes."""

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() not in {".yaml", ".yml"}:
            return False
        if not _is_workflow_path(path):
            return False
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            docs = load_yaml_documents_with_lines(text)
        except Exception:
            return False
        for doc, _, _, _ in docs:
            if (
                isinstance(doc, dict)
                and ("on" in doc or True in doc)
                and isinstance(doc.get("jobs"), dict)
            ):
                return True
        return False

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        text = path.read_text(encoding="utf-8")
        docs = load_yaml_documents_with_lines(text)
        job_lines = _extract_job_lines(text)
        step_lines = _find_step_lines(text)

        nodes: list[ResourceNode] = []
        for doc, start_line, end_line, _ in docs:
            if not isinstance(doc, dict):
                continue
            # PyYAML YAML 1.1 loads bare `on:` as boolean True.
            raw_on = doc.get("on") if "on" in doc else doc.get(True)
            raw_jobs = doc.get("jobs")
            if raw_on is None or not isinstance(raw_jobs, dict):
                continue

            triggers = _extract_triggers(raw_on)
            wf_name = str(doc.get("name") or path.stem)
            wf_permissions = doc.get("permissions")
            wf_env = _normalize_env_dict(doc.get("env"))

            normalized_jobs: list[dict[str, Any]] = []
            oidc_roles: list[str] = []
            gcp_service_accounts: list[str] = []
            gcp_wif_providers: list[str] = []
            actions_used: list[dict[str, Any]] = []
            references: list[str] = []

            for raw_job_id, raw_job in raw_jobs.items():
                job_id = str(raw_job_id)
                job_cfg = raw_job if isinstance(raw_job, dict) else {}
                job_perms = job_cfg.get("permissions")
                job_env = _normalize_env_dict(job_cfg.get("env"))
                raw_steps = job_cfg.get("steps")
                steps: list[dict[str, Any]] = []
                if isinstance(raw_steps, list):
                    for raw_step in raw_steps:
                        if not isinstance(raw_step, dict):
                            continue
                        uses = str(raw_step.get("uses") or "").strip()
                        with_cfg = (
                            {str(k): str(v) for k, v in raw_step["with"].items()}
                            if isinstance(raw_step.get("with"), dict)
                            else {}
                        )
                        run_script = str(raw_step.get("run") or "")
                        step_env = _normalize_env_dict(raw_step.get("env"))
                        s_line = step_lines.get(f"uses:{uses}", job_lines.get(job_id, start_line))
                        steps.append(
                            {
                                "name": str(raw_step.get("name") or ""),
                                "uses": uses,
                                "with": with_cfg,
                                "run": run_script,
                                "env": step_env,
                                "line": s_line,
                            }
                        )
                        if uses:
                            actions_used.append({"uses": uses, "line": s_line, "job": job_id})
                            uses_lower = uses.lower()
                            if any(tok in uses_lower for tok in _OIDC_ROLE_ACTIONS):
                                role_arn = with_cfg.get("role-to-assume", "")
                                if role_arn:
                                    oidc_roles.append(role_arn)
                                    role_match = _ROLE_ARN_RE.search(role_arn)
                                    if role_match:
                                        role_name = role_match.group(1).rsplit("/", 1)[-1]
                                        references.append(f"aws_iam_role:{role_name}")
                                gcp_sa = with_cfg.get("service_account", "")
                                if gcp_sa:
                                    gcp_service_accounts.append(gcp_sa)
                                    references.append(f"google_service_account:{gcp_sa}")
                                wif = with_cfg.get("workload_identity_provider", "")
                                if wif:
                                    gcp_wif_providers.append(wif)

                normalized_jobs.append(
                    {
                        "id": job_id,
                        "permissions": job_perms,
                        "env": job_env,
                        "line": job_lines.get(job_id, start_line),
                        "steps": steps,
                    }
                )

            address = f"workflow/{path.stem}"
            attrs: dict[str, Any] = {
                "name": wf_name,
                "triggers": triggers,
                "on": raw_on,
                "permissions": wf_permissions,
                "env": wf_env,
                "jobs": normalized_jobs,
                "actions": actions_used,
                "oidc_roles": oidc_roles,
                "gcp_service_accounts": gcp_service_accounts,
                "gcp_wif_providers": gcp_wif_providers,
            }

            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type="github_actions_workflow",
                    name=wf_name,
                    provider=CloudProvider.CICD,
                    source=ResourceSource.GITHUB_ACTIONS,
                    attributes=attrs,
                    references=list(dict.fromkeys(references)),
                    location=FileLocation(
                        file_path=rel_path,
                        start_line=start_line,
                        end_line=end_line,
                    ),
                    metadata={
                        "scope": scope,
                        "workflow_file": path.name,
                        "triggers": triggers,
                        "oidc_roles": oidc_roles,
                        "gcp_service_accounts": gcp_service_accounts,
                    },
                )
            )

        return nodes
