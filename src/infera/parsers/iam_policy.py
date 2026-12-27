"""Standalone IAM policy JSON parser and shared inline/data policy extractor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath
from infera.parsers.hcl_normalizer import (
    as_list,
    extract_terraform_references,
    parse_embedded_policy_doc,
)
from infera.parsers.terraform import is_terraform_plan_json


def _detect_iam_provider(data: dict[str, Any]) -> CloudProvider | None:
    if "Statement" in data:
        return CloudProvider.AWS
    if "bindings" in data and isinstance(data["bindings"], list):
        return CloudProvider.GCP
    if "Actions" in data or "AssignableScopes" in data:
        return CloudProvider.AZURE
    if "properties" in data and isinstance(data["properties"], dict):
        props = data["properties"]
        if "permissions" in props or "assignableScopes" in props:
            return CloudProvider.AZURE
    return None


class IAMPolicyParser(BaseParser):
    """Parses standalone AWS, GCP, and Azure IAM policy JSON documents."""

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() != ".json":
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            return False
        if not isinstance(data, dict) or is_terraform_plan_json(data):
            return False
        return _detect_iam_provider(data) is not None

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        content = path.read_text(encoding="utf-8")
        data = json.loads(content)
        if not isinstance(data, dict):
            return []
        provider = _detect_iam_provider(data)
        if provider is None:
            return []

        name = path.stem
        address = f"iam_policy_document.{name}"
        line_count = max(1, content.count("\n") + 1)

        return [
            ResourceNode(
                id=f"{scope}::{address}",
                address=address,
                resource_type="iam_policy_document",
                name=name,
                provider=provider,
                source=ResourceSource.IAM_POLICY,
                attributes=data,
                references=extract_terraform_references(data),
                location=FileLocation(
                    file_path=rel_path,
                    start_line=1,
                    end_line=line_count,
                ),
                metadata={"scope": scope},
            )
        ]


def _normalize_aws_statement(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize either JSON IAM Statement or HCL `data.aws_iam_policy_document` statement."""
    effect = str(raw.get("Effect") or raw.get("effect") or "Allow")
    actions = [
        str(a)
        for a in as_list(raw.get("Action") if "Action" in raw else raw.get("actions"))
    ]
    resources = [
        str(r)
        for r in as_list(
            raw.get("Resource") if "Resource" in raw else raw.get("resources")
        )
    ]
    not_actions = [
        str(a)
        for a in as_list(
            raw.get("NotAction") if "NotAction" in raw else raw.get("not_actions")
        )
    ]
    principal = raw.get("Principal") if "Principal" in raw else raw.get("principals")
    return {
        "Effect": effect,
        "Action": actions,
        "NotAction": not_actions,
        "Resource": resources,
        "Principal": principal,
        "Condition": raw.get("Condition") or raw.get("condition"),
    }


def extract_iam_statements(
    node: ResourceNode,
    graph: InfrastructureGraph | None = None,
) -> list[dict[str, Any]]:
    """Extract normalized IAM statements from a policy resource, data source, or JSON file."""
    statements: list[dict[str, Any]] = []

    # Standalone JSON policy document.
    if node.resource_type == "iam_policy_document":
        raw_stmts = as_list(node.attributes.get("Statement"))
        return [
            _normalize_aws_statement(s)
            for s in raw_stmts
            if isinstance(s, dict)
        ]

    # Terraform `data.aws_iam_policy_document`.
    if node.resource_type == "data.aws_iam_policy_document":
        raw_stmts = as_list(node.attributes.get("statement"))
        return [
            _normalize_aws_statement(s)
            for s in raw_stmts
            if isinstance(s, dict)
        ]

    # Inline policy attribute on `aws_iam_role_policy`, `aws_iam_policy`, etc.
    raw_policy = node.attributes.get("policy")
    if raw_policy is not None:
        doc = parse_embedded_policy_doc(raw_policy)
        if doc is not None and "Statement" in doc:
            for s in as_list(doc.get("Statement")):
                if isinstance(s, dict):
                    statements.append(_normalize_aws_statement(s))
            if statements:
                return statements

        # Check if `policy` references a `data.aws_iam_policy_document`.
        if isinstance(raw_policy, str) and graph is not None:
            scope = str(node.metadata.get("scope", "."))
            for ref in extract_terraform_references(raw_policy):
                target = graph.get_by_address(ref, scope=scope)
                if target is not None and target.resource_type == "data.aws_iam_policy_document":
                    statements.extend(extract_iam_statements(target, graph))
            if statements:
                return statements

    # Fallback: check `assume_role_policy` or any referenced data policy doc.
    if graph is not None and not statements:
        scope = str(node.metadata.get("scope", "."))
        for ref in node.references:
            if ref.startswith("data.aws_iam_policy_document."):
                target = graph.get_by_address(ref, scope=scope)
                if target is not None:
                    statements.extend(extract_iam_statements(target, graph))

    return statements


def extract_assume_role_statements(
    role_node: ResourceNode,
    graph: InfrastructureGraph | None = None,
) -> list[dict[str, Any]]:
    """Extract normalized trust policy statements from an `aws_iam_role`."""
    raw_trust = role_node.attributes.get("assume_role_policy")
    if raw_trust is None:
        return []

    doc = parse_embedded_policy_doc(raw_trust)
    if doc is not None and "Statement" in doc:
        return [
            _normalize_aws_statement(s)
            for s in as_list(doc.get("Statement"))
            if isinstance(s, dict)
        ]
    if isinstance(raw_trust, str) and graph is not None:
        stmts: list[dict[str, Any]] = []
        scope = str(role_node.metadata.get("scope", "."))
        for ref in extract_terraform_references(raw_trust):
            target = graph.get_by_address(ref, scope=scope)
            if target is not None:
                stmts.extend(extract_iam_statements(target, graph))
        return stmts
    return []


def extract_assume_role_principals(
    role_node: ResourceNode,
    graph: InfrastructureGraph | None = None,
) -> list[str]:
    """Extract service principals from an `aws_iam_role`'s trust policy."""
    principals: list[str] = []
    stmts = extract_assume_role_statements(role_node, graph)

    for stmt in stmts:
        if stmt.get("Effect", "Allow").lower() != "allow":
            continue
        principal = stmt.get("Principal")
        if isinstance(principal, dict):
            svc = principal.get("Service")
            for item in as_list(svc):
                if isinstance(item, str):
                    principals.append(item.lower())
        elif isinstance(principal, list):
            for p_block in principal:
                if isinstance(p_block, dict):
                    ptype = str(p_block.get("type", "")).lower()
                    if ptype == "service":
                        for item in as_list(p_block.get("identifiers")):
                            if isinstance(item, str):
                                principals.append(item.lower())
    return principals
