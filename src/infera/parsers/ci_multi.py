"""GitLab CI (.gitlab-ci.yml) and Bitbucket Pipelines (bitbucket-pipelines.yml) parser."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import (
    BaseParser,
    load_yaml_documents_with_lines,
    make_scope,
    to_posix_relpath,
)

_SECRET_VAR_TOKENS = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "OPENAI",
    "ANTHROPIC",
    "AWS_SECRET_ACCESS_KEY",
    "HF_TOKEN",
    "GEMINI",
    "PINECONE",
)
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_PRINT_SECRET_RE = re.compile(
    r"""(?:\becho\b[^;\n]*\$(?:\{?(?:OPENAI|ANTHROPIC|AWS_SECRET|HF_TOKEN|GEMINI|PINECONE|[A-Z_]*(?:API_KEY|SECRET|TOKEN)))|\bprintenv\b|\benv\s*(?:$|\||;))""",
    re.I,
)
_PLACEHOLDER_MARKERS = ("example", "placeholder", "changeme", "your_", "your-", "fake-for-", "for-tests", "dummy")


def _is_placeholder(val: str) -> bool:
    low = val.strip().lower()
    return not low or low.startswith(("$", "{{")) or any(m in low for m in _PLACEHOLDER_MARKERS)


def _iter_scripts(obj: Any) -> list[str]:
    scripts: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in {"script", "before_script", "after_script"}:
                if isinstance(v, list):
                    scripts.extend(str(item) for item in v)
                elif isinstance(v, str):
                    scripts.append(v)
            else:
                scripts.extend(_iter_scripts(v))
    elif isinstance(obj, list):
        for item in obj:
            scripts.extend(_iter_scripts(item))
    return scripts


def _audit_gitlab_doc(doc: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    unmasked_vars: list[str] = []
    script_leaks: list[str] = []
    unpinned_includes: list[str] = []
    broad_oidc: list[str] = []

    raw_vars = doc.get("variables")
    if isinstance(raw_vars, dict):
        for k, v in raw_vars.items():
            k_str = str(k)
            k_up = k_str.upper()
            is_secret_name = any(tok in k_up for tok in _SECRET_VAR_TOKENS)
            if isinstance(v, dict):
                val = str(v.get("value", ""))
                if is_secret_name and v.get("masked") is False:
                    unmasked_vars.append(k_str)
                    issues.append(f"variable '{k_str}' sets masked: false")
                if is_secret_name and v.get("protected") is False:
                    issues.append(f"variable '{k_str}' sets protected: false")
                if is_secret_name and len(val.strip()) >= 8 and not _is_placeholder(val):
                    unmasked_vars.append(k_str)
                    issues.append(f"plaintext secret variable '{k_str}' in .gitlab-ci.yml")
            elif isinstance(v, str) and is_secret_name and len(v.strip()) >= 8 and not _is_placeholder(v):
                unmasked_vars.append(k_str)
                issues.append(f"plaintext secret variable '{k_str}' in .gitlab-ci.yml")

    # Includes pinning
    includes = doc.get("include")
    inc_list = includes if isinstance(includes, list) else ([includes] if includes is not None else [])
    for inc in inc_list:
        if isinstance(inc, dict):
            if "remote" in inc:
                remote = str(inc["remote"])
                if not _SHA_RE.search(remote):
                    unpinned_includes.append(remote)
                    issues.append(f"unpinned remote include '{remote}'")
            elif "project" in inc:
                ref = str(inc.get("ref", "")).strip()
                if not ref or not _SHA_RE.match(ref):
                    unpinned_includes.append(f"{inc['project']}@{ref or 'HEAD'}")
                    issues.append(f"unpinned project include '{inc['project']}' ref='{ref or 'default'}'")
        elif isinstance(inc, str) and inc.startswith(("http://", "https://")) and not _SHA_RE.search(inc):
            unpinned_includes.append(inc)
            issues.append(f"unpinned remote include '{inc}'")

    # OIDC id_tokens
    def _walk_oidc(node: Any) -> None:
        if isinstance(node, dict):
            tokens = node.get("id_tokens")
            if isinstance(tokens, dict):
                for tname, tcfg in tokens.items():
                    if isinstance(tcfg, dict):
                        aud = tcfg.get("aud")
                        aud_str = str(aud).strip() if aud is not None else ""
                        if not aud_str or aud_str == "*":
                            broad_oidc.append(str(tname))
                            issues.append(f"id_tokens.{tname} uses unrestricted aud='{aud_str or '*'}'")
            for v in node.values():
                _walk_oidc(v)
        elif isinstance(node, list):
            for it in node:
                _walk_oidc(it)

    _walk_oidc(doc)

    # Script secret printing
    for line in _iter_scripts(doc):
        if _PRINT_SECRET_RE.search(line):
            script_leaks.append(line.strip()[:80])
            issues.append(f"script prints secret/env: '{line.strip()[:60]}'")

    return {
        "issues": list(dict.fromkeys(issues)),
        "unmasked_vars": list(dict.fromkeys(unmasked_vars)),
        "script_leaks": list(dict.fromkeys(script_leaks)),
        "unpinned_includes": list(dict.fromkeys(unpinned_includes)),
        "broad_oidc": list(dict.fromkeys(broad_oidc)),
    }


def _audit_bitbucket_doc(doc: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    script_leaks: list[str] = []
    broad_oidc: list[str] = []
    unmasked_vars: list[str] = []

    raw_text = str(doc)
    for line in _iter_scripts(doc):
        if _PRINT_SECRET_RE.search(line):
            script_leaks.append(line.strip()[:80])
            issues.append(f"bitbucket script prints secret/env: '{line.strip()[:60]}'")

    # Detect unguarded OIDC or inline secret env assignments
    if re.search(r"""['"]?oidc['"]?\s*:\s*true\b""", raw_text, re.I) and not re.search(
        r"""['"]?deployment['"]?\s*:""", raw_text, re.I
    ):
        broad_oidc.append("oidc: true without deployment guard")
        issues.append("bitbucket pipeline enables OIDC without protected deployment environment")

    for line in _iter_scripts(doc):
        m = re.search(r"""export\s+([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN)[A-Z0-9_]*)=['"]?([^\s'";]+)""", line)
        if m and not _is_placeholder(m.group(2)) and len(m.group(2)) >= 8:
            unmasked_vars.append(m.group(1))
            issues.append(f"plaintext export of secret '{m.group(1)}'")

    return {
        "issues": list(dict.fromkeys(issues)),
        "unmasked_vars": list(dict.fromkeys(unmasked_vars)),
        "script_leaks": list(dict.fromkeys(script_leaks)),
        "unpinned_includes": [],
        "broad_oidc": list(dict.fromkeys(broad_oidc)),
    }


class GitLabBitbucketCIParser(BaseParser):
    """Parses `.gitlab-ci.yml`/`.yaml` and `bitbucket-pipelines.yml`/`.yaml`."""

    def can_parse(self, path: Path) -> bool:
        name = path.name.lower()
        return name in {
            ".gitlab-ci.yml",
            ".gitlab-ci.yaml",
            "bitbucket-pipelines.yml",
            "bitbucket-pipelines.yaml",
        }

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        text = path.read_text(encoding="utf-8", errors="ignore")
        docs = load_yaml_documents_with_lines(text)
        name = path.name.lower()
        is_gitlab = "gitlab" in name

        nodes: list[ResourceNode] = []
        for idx, (doc, start_line, end_line, _) in enumerate(docs, start=1):
            if not isinstance(doc, dict):
                continue
            audit = _audit_gitlab_doc(doc) if is_gitlab else _audit_bitbucket_doc(doc)
            rtype = "gitlab_ci_pipeline" if is_gitlab else "bitbucket_pipeline"
            src = ResourceSource.GITLAB_CI if is_gitlab else ResourceSource.BITBUCKET_CI
            suffix = "" if idx == 1 else f"_{idx}"
            addr = f"{rtype}.pipeline{suffix}"
            nodes.append(
                ResourceNode(
                    id=f"{scope}::{addr}",
                    address=addr,
                    resource_type=rtype,
                    name=path.name,
                    provider=CloudProvider.CICD,
                    source=src,
                    attributes=audit,
                    location=FileLocation(file_path=rel_path, start_line=start_line, end_line=end_line),
                    metadata={"scope": scope},
                )
            )
        return nodes
