"""AWS CloudFormation & SAM parser normalizing AI/IAM/S3 resources into canonical models."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_CFN_TYPE_MAP: dict[str, str] = {
    "AWS::SageMaker::NotebookInstance": "aws_sagemaker_notebook_instance",
    "AWS::SageMaker::Domain": "aws_sagemaker_domain",
    "AWS::SageMaker::EndpointConfig": "aws_sagemaker_endpoint_configuration",
    "AWS::SageMaker::Model": "aws_sagemaker_model",
    "AWS::SageMaker::FeatureGroup": "aws_sagemaker_feature_group",
    "AWS::SageMaker::NotebookInstanceLifecycleConfig": "aws_sagemaker_notebook_instance_lifecycle_configuration",
    "AWS::Bedrock::Agent": "aws_bedrockagent_agent",
    "AWS::Bedrock::KnowledgeBase": "aws_bedrockagent_knowledge_base",
    "AWS::Bedrock::Guardrail": "aws_bedrock_guardrail",
    "AWS::IAM::Role": "aws_iam_role",
    "AWS::IAM::Policy": "aws_iam_policy",
    "AWS::S3::Bucket": "aws_s3_bucket",
    "AWS::OpenSearchServerless::SecurityPolicy": "aws_opensearchserverless_security_policy",
    "AWS::OpenSearchServerless::Collection": "aws_opensearchserverless_collection",
}

_CFN_TAGS = (
    "Ref",
    "GetAtt",
    "Sub",
    "Join",
    "FindInMap",
    "If",
    "Not",
    "Equals",
    "Select",
    "Split",
    "Base64",
    "ImportValue",
)

_SUB_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_.]*)\}")


class _CFNSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader subclass supporting CloudFormation intrinsic tags."""


def _make_tag_constructor(tag_name: str) -> Any:
    fn_key = "Ref" if tag_name == "Ref" else f"Fn::{tag_name}"

    def _ctor(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
        if isinstance(node, yaml.ScalarNode):
            val = loader.construct_scalar(node)
            if tag_name == "GetAtt" and isinstance(val, str):
                return {fn_key: val.split(".", 1)}
            return {fn_key: val}
        if isinstance(node, yaml.SequenceNode):
            return {fn_key: loader.construct_sequence(node, deep=True)}
        if isinstance(node, yaml.MappingNode):
            return {fn_key: loader.construct_mapping(node, deep=True)}
        return {fn_key: None}

    return _ctor


for _tag in _CFN_TAGS:
    _CFNSafeLoader.add_constructor(f"!{_tag}", _make_tag_constructor(_tag))


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _to_snake_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        # Preserve IAM Policy document PascalCase keys.
        if "Statement" in obj or ("Effect" in obj and ("Action" in obj or "Principal" in obj)):
            return obj
        return {_camel_to_snake(str(k)): _to_snake_keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_snake_keys(item) for item in obj]
    return obj


def _extract_resource_lines(text: str) -> dict[str, int]:
    """Find 1-indexed line numbers for top-level CloudFormation Resources/Parameters keys."""
    lines = text.splitlines()
    mapping: dict[str, int] = {}
    section = ""
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not line.startswith(" ") and stripped.startswith(("Resources:", "Parameters:")):
            section = stripped.rstrip(":")
            continue
        if not line.startswith(" ") and stripped and not stripped.startswith("#"):
            section = ""
            continue
        if section in {"Resources", "Parameters"} and re.match(r"^  [A-Za-z0-9]+:\s*$", line):
            logical_id = stripped.rstrip(":")
            mapping[f"{section}.{logical_id}"] = idx
    return mapping


def _is_cfn_dict(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if "AWSTemplateFormatVersion" in data:
        return True
    resources = data.get("Resources")
    if isinstance(resources, dict):
        return any(
            isinstance(res, dict) and str(res.get("Type", "")).startswith("AWS::")
            for res in resources.values()
        )
    return False


def _resolve_cfn_value(
    val: Any,
    params: dict[str, Any],
    mappings: dict[str, Any],
    logical_to_addr: dict[str, str],
    refs_out: list[str],
) -> Any:
    if isinstance(val, dict):
        if len(val) == 1:
            key, arg = next(iter(val.items()))
            if key == "Ref" and isinstance(arg, str):
                if arg in logical_to_addr:
                    addr = logical_to_addr[arg]
                    if addr not in refs_out:
                        refs_out.append(addr)
                    return f"${{{addr}.id}}"
                if arg in params:
                    return params[arg]
                return f"${{{arg}}}"
            if key == "Fn::GetAtt":
                parts = arg if isinstance(arg, list) else str(arg).split(".", 1)
                if parts:
                    logical = str(parts[0])
                    attr = str(parts[1]) if len(parts) > 1 else "arn"
                    if logical in logical_to_addr:
                        addr = logical_to_addr[logical]
                        if addr not in refs_out:
                            refs_out.append(addr)
                        return f"${{{addr}.{attr.lower()}}}"
                return str(arg)
            if key == "Fn::Sub":
                tpl = str(arg[0]) if isinstance(arg, list) and arg else str(arg)
                local_map = arg[1] if isinstance(arg, list) and len(arg) > 1 and isinstance(arg[1], dict) else {}

                def _sub_repl(match: re.Match[str]) -> str:
                    token = match.group(1)
                    base_id = token.split(".", 1)[0]
                    if token in local_map:
                        return str(
                            _resolve_cfn_value(
                                local_map[token], params, mappings, logical_to_addr, refs_out
                            )
                        )
                    if base_id in logical_to_addr:
                        addr = logical_to_addr[base_id]
                        if addr not in refs_out:
                            refs_out.append(addr)
                        return f"${{{addr}}}"
                    if token in params:
                        return str(params[token])
                    return match.group(0)

                return _SUB_VAR_RE.sub(_sub_repl, tpl)
            if key == "Fn::Join" and isinstance(arg, list) and len(arg) == 2:
                sep = str(arg[0])
                items = arg[1] if isinstance(arg[1], list) else [arg[1]]
                resolved_items = [
                    str(_resolve_cfn_value(i, params, mappings, logical_to_addr, refs_out))
                    for i in items
                ]
                return sep.join(resolved_items)
            if key == "Fn::FindInMap" and isinstance(arg, list) and len(arg) == 3:
                mname = str(arg[0])
                k1 = str(_resolve_cfn_value(arg[1], params, mappings, logical_to_addr, refs_out))
                k2 = str(_resolve_cfn_value(arg[2], params, mappings, logical_to_addr, refs_out))
                mapped = mappings.get(mname, {}).get(k1, {}).get(k2)
                if mapped is not None:
                    return mapped
        return {
            k: _resolve_cfn_value(v, params, mappings, logical_to_addr, refs_out)
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [
            _resolve_cfn_value(item, params, mappings, logical_to_addr, refs_out)
            for item in val
        ]
    return val


def _load_cfn(path: Path) -> tuple[Any, str]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix.lower() == ".json":
        return (json.loads(text), text)
    return (yaml.load(text, Loader=_CFNSafeLoader), text)


class CloudFormationParser(BaseParser):
    """Parses AWS CloudFormation / SAM templates into canonical ResourceNodes."""

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() not in {".yaml", ".yml", ".json"}:
            return False
        try:
            data, _ = _load_cfn(path)
        except Exception:
            return False
        return _is_cfn_dict(data)

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        data, text = _load_cfn(path)
        if not isinstance(data, dict):
            return []

        line_map = _extract_resource_lines(text)
        raw_params_obj = data.get("Parameters")
        raw_params: dict[str, Any] = raw_params_obj if isinstance(raw_params_obj, dict) else {}
        mappings_obj = data.get("Mappings")
        mappings: dict[str, Any] = mappings_obj if isinstance(mappings_obj, dict) else {}
        raw_resources_obj = data.get("Resources")
        raw_resources: dict[str, Any] = raw_resources_obj if isinstance(raw_resources_obj, dict) else {}

        param_defaults: dict[str, Any] = {}
        nodes: list[ResourceNode] = []

        # Emit parameter nodes for INF-STF-003 (NoEcho checks).
        for param_name, param_def in raw_params.items():
            pdef = param_def if isinstance(param_def, dict) else {}
            if "Default" in pdef:
                param_defaults[str(param_name)] = pdef["Default"]
            p_line = line_map.get(f"Parameters.{param_name}", 1)
            address = f"cfn_parameter.{param_name}"
            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type="cfn_parameter",
                    name=str(param_name),
                    provider=CloudProvider.AWS,
                    source=ResourceSource.CLOUDFORMATION,
                    attributes=_to_snake_keys(pdef),
                    location=FileLocation(file_path=rel_path, start_line=p_line, end_line=p_line),
                    metadata={"scope": scope, "cfn_type": "Parameter"},
                )
            )

        # Build logical_id -> canonical address lookup first so cross-resource refs resolve cleanly.
        logical_to_addr: dict[str, str] = {}
        for logical_id, res_def in raw_resources.items():
            if not isinstance(res_def, dict):
                continue
            cfn_type = str(res_def.get("Type", ""))
            canonical_type = _CFN_TYPE_MAP.get(cfn_type, _camel_to_snake(cfn_type.replace("::", "_")))
            logical_to_addr[str(logical_id)] = f"{canonical_type}.{logical_id}"

        for logical_id, res_def in raw_resources.items():
            if not isinstance(res_def, dict):
                continue
            cfn_type = str(res_def.get("Type", ""))
            canonical_type = _CFN_TYPE_MAP.get(cfn_type, _camel_to_snake(cfn_type.replace("::", "_")))
            raw_props = res_def.get("Properties") if isinstance(res_def.get("Properties"), dict) else {}

            refs: list[str] = []
            resolved_props = _resolve_cfn_value(
                raw_props, param_defaults, mappings, logical_to_addr, refs
            )
            attrs = _to_snake_keys(resolved_props) if isinstance(resolved_props, dict) else {}

            # Normalize specific CloudFormation property differences to match AWS rules.
            if cfn_type == "AWS::IAM::Role" and "assume_role_policy_document" in attrs:
                attrs["assume_role_policy"] = attrs.pop("assume_role_policy_document")
            if cfn_type == "AWS::IAM::Policy" and "policy_document" in attrs:
                attrs["policy"] = attrs.pop("policy_document")
            if cfn_type == "AWS::S3::Bucket" and "bucket_name" in attrs:
                attrs["bucket"] = attrs["bucket_name"]
            if cfn_type == "AWS::OpenSearchServerless::SecurityPolicy":
                if "name" in attrs:
                    attrs["name"] = str(attrs["name"])
                if "type" in attrs:
                    attrs["type"] = str(attrs["type"]).lower()

            r_line = line_map.get(f"Resources.{logical_id}", 1)
            address = logical_to_addr[str(logical_id)]

            nodes.append(
                ResourceNode(
                    id=f"{scope}::{address}",
                    address=address,
                    resource_type=canonical_type,
                    name=str(logical_id),
                    provider=CloudProvider.AWS,
                    source=ResourceSource.CLOUDFORMATION,
                    attributes=attrs,
                    references=list(dict.fromkeys(refs)),
                    location=FileLocation(file_path=rel_path, start_line=r_line, end_line=r_line),
                    metadata={"scope": scope, "cfn_type": cfn_type, "logical_id": str(logical_id)},
                )
            )

            # Expand inline AWS::IAM::Role Policies into canonical aws_iam_role_policy nodes.
            if cfn_type == "AWS::IAM::Role":
                inline_policies = resolved_props.get("Policies", []) if isinstance(resolved_props, dict) else []
                if isinstance(inline_policies, list):
                    for idx, pol in enumerate(inline_policies):
                        if not isinstance(pol, dict):
                            continue
                        pol_name = str(pol.get("PolicyName") or f"{logical_id}_policy_{idx}")
                        pol_doc = pol.get("PolicyDocument")
                        pol_addr = f"aws_iam_role_policy.{logical_id}_{idx}"
                        nodes.append(
                            ResourceNode(
                                id=f"{scope}::{pol_addr}",
                                address=pol_addr,
                                resource_type="aws_iam_role_policy",
                                name=pol_name,
                                provider=CloudProvider.AWS,
                                source=ResourceSource.CLOUDFORMATION,
                                attributes={
                                    "name": pol_name,
                                    "role": str(logical_id),
                                    "policy": pol_doc,
                                },
                                references=[address],
                                location=FileLocation(
                                    file_path=rel_path, start_line=r_line, end_line=r_line
                                ),
                                metadata={"scope": scope, "cfn_type": "AWS::IAM::Role::InlinePolicy"},
                            )
                        )

            # Expand S3 PublicAccessBlockConfiguration into synthetic aws_s3_bucket_public_access_block.
            if cfn_type == "AWS::S3::Bucket":
                pab = attrs.get("public_access_block_configuration")
                if isinstance(pab, dict):
                    pab_addr = f"aws_s3_bucket_public_access_block.{logical_id}"
                    nodes.append(
                        ResourceNode(
                            id=f"{scope}::{pab_addr}",
                            address=pab_addr,
                            resource_type="aws_s3_bucket_public_access_block",
                            name=f"{logical_id}_pab",
                            provider=CloudProvider.AWS,
                            source=ResourceSource.CLOUDFORMATION,
                            attributes={**pab, "bucket": attrs.get("bucket", str(logical_id))},
                            references=[address],
                            location=FileLocation(
                                file_path=rel_path, start_line=r_line, end_line=r_line
                            ),
                            metadata={"scope": scope, "cfn_type": "AWS::S3::Bucket::PublicAccessBlock"},
                        )
                    )

        return nodes
