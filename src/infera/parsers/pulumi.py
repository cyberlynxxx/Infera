"""Pulumi Python & TypeScript cloud AI/IAM/storage parser (stdlib only)."""

from __future__ import annotations

import re
from pathlib import Path

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_SKIP_DIR_PARTS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"})

_PULUMI_IMPORT_RE = re.compile(
    r"""(?:import\s+pulumi_|from\s+pulumi_|from\s+['"]@pulumi/|require\s*\(\s*['"]@pulumi/)"""
)

# Matches Python/TS constructor calls like sagemaker.NotebookInstance("name", ...)
_CONSTRUCT_RE = re.compile(
    r"""\b(?:[a-zA-Z_][\w]*\.)?(sagemaker\.NotebookInstance|sagemaker\.Domain|bedrock\.Agent|iam\.RolePolicy|iam\.Policy|iam\.Role|s3\.Bucket|s3\.BucketV2|vertex\.AiEndpoint|vertex\.AiIndex|cognitiveservices\.Account|NotebookInstance|Domain|Agent|RolePolicy|Bucket|BucketV2|AiEndpoint|Account)\s*\(\s*['"]([^'"]+)['"]([^)]*)\)""",
    re.S,
)

_TYPED_KIND_MAP: dict[str, tuple[str, CloudProvider]] = {
    "sagemaker.notebookinstance": ("aws_sagemaker_notebook_instance", CloudProvider.AWS),
    "notebookinstance": ("aws_sagemaker_notebook_instance", CloudProvider.AWS),
    "sagemaker.domain": ("aws_sagemaker_domain", CloudProvider.AWS),
    "bedrock.agent": ("aws_bedrockagent_agent", CloudProvider.AWS),
    "iam.role": ("aws_iam_role", CloudProvider.AWS),
    "iam.rolepolicy": ("aws_iam_role_policy", CloudProvider.AWS),
    "rolepolicy": ("aws_iam_role_policy", CloudProvider.AWS),
    "iam.policy": ("aws_iam_policy", CloudProvider.AWS),
    "s3.bucket": ("aws_s3_bucket", CloudProvider.AWS),
    "s3.bucketv2": ("aws_s3_bucket", CloudProvider.AWS),
    "bucket": ("aws_s3_bucket", CloudProvider.AWS),
    "bucketv2": ("aws_s3_bucket", CloudProvider.AWS),
    "vertex.aiendpoint": ("google_vertex_ai_endpoint", CloudProvider.GCP),
    "aiendpoint": ("google_vertex_ai_endpoint", CloudProvider.GCP),
    "vertex.aiindex": ("google_vertex_ai_index", CloudProvider.GCP),
    "cognitiveservices.account": ("azurerm_cognitive_account", CloudProvider.AZURE),
}


def _has_pulumi_yaml(path: Path) -> bool:
    cur = path.resolve().parent
    for _ in range(5):
        if (cur / "Pulumi.yaml").is_file() or (cur / "Pulumi.yml").is_file():
            return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _detect_pulumi_issues(kind: str, body: str) -> list[str]:
    low = body.lower()
    issues: list[str] = []

    if kind == "aws_sagemaker_notebook_instance":
        if "direct_internet_access" in low and "disabled" not in low:
            issues.append("direct_internet_access enabled")
        elif "direct_internet_access" not in low and "directinternetaccess" not in low:
            issues.append("direct_internet_access omitted (defaults to Enabled)")
        if "directinternetaccess" in low and "disabled" not in low:
            issues.append("directInternetAccess enabled")
        if "kms_key_id" not in low and "kmskeyid" not in low:
            issues.append("missing kms_key_id")

    elif kind == "aws_sagemaker_domain":
        if "kms_key_id" not in low and "kmskeyid" not in low:
            issues.append("missing kms_key_id")
        if "vpc_id" not in low and "vpcid" not in low:
            issues.append("missing vpc_id")

    elif kind == "aws_bedrockagent_agent":
        if "guardrail" not in low:
            issues.append("missing guardrail_configuration")

    elif kind in {"aws_iam_role_policy", "aws_iam_policy"}:
        has_star_action = bool(re.search(r"""['"](?:\*|s3:\*|bedrock:\*|iam:\*|sagemaker:\*)['"]""", body, re.I))
        has_star_res = bool(re.search(r"""resource['"]?\s*[:=]\s*['"]\*['"]""", body, re.I))
        if has_star_action and has_star_res:
            issues.append("wildcard IAM policy grants broad actions on Resource '*'")

    elif kind == "aws_s3_bucket":
        if re.search(r"""acl\s*[:=]\s*['"]public-read""", body, re.I):
            issues.append("public-read ACL on model/AI bucket")
        if not any(tok in low for tok in ("server_side_encryption", "serversideencryption", "kms_master_key_id", "kmsmasterkeyid")):
            issues.append("missing KMS server-side encryption")

    elif kind in {"google_vertex_ai_endpoint", "google_vertex_ai_index"}:
        if "encryption_spec" not in low and "encryptionspec" not in low:
            issues.append("missing encryption_spec KMS key")

    elif kind == "azurerm_cognitive_account":
        if re.search(r"""public_network_access_enabled\s*[:=]\s*true|publicnetworkaccessenabled\s*[:=]\s*true""", low):
            issues.append("public_network_access_enabled is true")
        if re.search(r"""local_auth_enabled\s*[:=]\s*true|localauthenabled\s*[:=]\s*true""", low):
            issues.append("local_auth_enabled is true")

    return issues


class PulumiParser(BaseParser):
    """Supplemental parser extracting Pulumi Python/TS cloud AI & IAM resources."""

    def can_parse(self, path: Path) -> bool:
        if any(part in _SKIP_DIR_PARTS for part in path.parts):
            return False
        if path.suffix.lower() not in {".py", ".ts", ".js", ".mjs"}:
            return False
        return _has_pulumi_yaml(path)

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        if not path.is_file():
            return []
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        if not _PULUMI_IMPORT_RE.search(text):
            return []

        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        nodes: list[ResourceNode] = []
        seen: set[str] = set()

        for m in _CONSTRUCT_RE.finditer(text):
            raw_ctor = m.group(1)
            res_name = m.group(2)
            body = m.group(3)
            # Only accept bare constructor names if module qualifier matches Pulumi
            low_ctor = raw_ctor.lower()
            mapped = _TYPED_KIND_MAP.get(low_ctor)
            if mapped is None:
                continue
            if "." not in raw_ctor and low_ctor in {"account", "domain", "agent", "bucket"}:
                continue
            canonical_type, provider = mapped
            addr = f"pulumi_resource.{res_name}"
            if addr in seen:
                continue
            seen.add(addr)
            line = _line_of(text, m.start())
            issues = _detect_pulumi_issues(canonical_type, body)
            nodes.append(
                ResourceNode(
                    id=f"{scope}::{addr}",
                    address=addr,
                    resource_type="pulumi_resource",
                    name=res_name,
                    provider=provider,
                    source=ResourceSource.PULUMI,
                    attributes={
                        "pulumi_type": raw_ctor,
                        "canonical_type": canonical_type,
                        "issues": issues,
                        "raw_args_preview": body.strip()[:240],
                    },
                    location=FileLocation(file_path=rel_path, start_line=line, end_line=line),
                    metadata={"scope": scope, "canonical_type": canonical_type},
                )
            )
        return nodes
