"""Custom Policy-as-Code YAML rule loader and deterministic evaluator."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator

from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.tf_resolver import is_unresolved
from infera.rules.registry import RuleFunc

MatchOperator = Literal[
    "exists",
    "not_exists",
    "equals",
    "not_equals",
    "contains",
    "not_contains",
    "regex",
    "in",
    "not_in",
]


class CustomRuleError(ValueError):
    """Raised when a custom YAML rule file fails parsing or schema validation."""


class MatchCondition(BaseModel):
    """Single field assertion inside a custom YAML rule."""

    field: str = Field(min_length=1)
    operator: MatchOperator
    value: Any = None

    @model_validator(mode="after")
    def _validate_operator_value(self) -> MatchCondition:
        if self.operator in {"exists", "not_exists"}:
            return self
        if self.value is None:
            raise ValueError(
                f"Operator '{self.operator}' requires a non-null 'value' for field '{self.field}'."
            )
        if self.operator in {"in", "not_in"} and not isinstance(self.value, list):
            raise ValueError(
                f"Operator '{self.operator}' requires a list 'value' for field '{self.field}'."
            )
        if self.operator == "regex":
            try:
                re.compile(str(self.value))
            except re.error as exc:
                raise ValueError(
                    f"Invalid regex '{self.value}' for field '{self.field}': {exc}"
                ) from exc
        return self


class MatchSpec(BaseModel):
    """Resource targeting and boolean condition combinators for a custom rule."""

    resource_types: list[str] = Field(min_length=1)
    all_of: list[MatchCondition] = Field(default_factory=list)
    any_of: list[MatchCondition] = Field(default_factory=list)
    none_of: list[MatchCondition] = Field(default_factory=list)


class CustomRuleSpec(BaseModel):
    """Strict Pydantic schema for a user-authored YAML security rule."""

    id: str = Field(min_length=3)
    title: str = Field(min_length=3)
    severity: Severity
    provider: CloudProvider = CloudProvider.MULTI
    owasp_llm: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    description: str = Field(min_length=3)
    remediation: list[str] | str = Field(default_factory=list)
    patch_snippet: str = ""
    match: MatchSpec


def resolve_field_path(node: ResourceNode, field_path: str) -> tuple[bool, Any]:
    """Resolve a dot-path expression against a ResourceNode.

    Supports:
    - `properties.<path>` (alias for `node.attributes`)
    - `attributes.<path>`
    - `metadata.<path>`
    - top-level `name`, `address`, `resource_type`, `provider`
    - bare `<path>` resolving directly inside `node.attributes`
    """
    parts = [p for p in field_path.split(".") if p]
    if not parts:
        return (False, None)

    head = parts[0]
    rest = parts[1:]

    if head in {"properties", "attributes"}:
        current: Any = node.attributes
    elif head == "metadata":
        current = node.metadata
    elif head in {"name", "address", "resource_type", "provider"} and not rest:
        val = getattr(node, head)
        return (True, val.value if hasattr(val, "value") else val)
    else:
        current = node.attributes
        rest = parts

    for part in rest:
        if isinstance(current, dict):
            if part not in current:
                return (False, None)
            current = current[part]
        elif isinstance(current, list):
            if part.isdigit():
                idx = int(part)
                if idx >= len(current):
                    return (False, None)
                current = current[idx]
            else:
                extracted = [
                    item[part]
                    for item in current
                    if isinstance(item, dict) and part in item
                ]
                if not extracted:
                    return (False, None)
                current = extracted[0] if len(extracted) == 1 else extracted
        else:
            return (False, None)

    if current is None:
        return (False, None)
    return (True, current)


def _evaluate_condition(node: ResourceNode, cond: MatchCondition) -> tuple[bool, str]:
    exists, value = resolve_field_path(node, cond.field)
    if is_unresolved(value):
        return (False, "")

    op = cond.operator
    target = cond.value

    if op == "exists":
        matched = exists and value != "" and value != [] and value != {}
        return (matched, f"{cond.field} exists ({value!r})" if matched else "")
    if op == "not_exists":
        matched = (not exists) or value == "" or value == [] or value == {}
        return (matched, f"{cond.field} is missing or empty" if matched else "")

    if not exists:
        return (False, "")

    if op == "equals":
        matched = _scalar_eq(value, target)
        return (matched, f"{cond.field} == {value!r}" if matched else "")
    if op == "not_equals":
        matched = not _scalar_eq(value, target)
        return (matched, f"{cond.field} != {target!r} (got {value!r})" if matched else "")
    if op == "contains":
        matched = _value_contains(value, target)
        return (matched, f"{cond.field} contains {target!r}" if matched else "")
    if op == "not_contains":
        matched = not _value_contains(value, target)
        return (matched, f"{cond.field} does not contain {target!r}" if matched else "")
    if op == "regex":
        matched = re.search(str(target), str(value)) is not None
        return (matched, f"{cond.field} matches /{target}/ ({value!r})" if matched else "")
    if op == "in":
        items = list(target) if isinstance(target, list) else []
        matched = any(_scalar_eq(value, item) for item in items)
        return (matched, f"{cond.field} ({value!r}) in {items!r}" if matched else "")
    if op == "not_in":
        items = list(target) if isinstance(target, list) else []
        matched = not any(_scalar_eq(value, item) for item in items)
        return (matched, f"{cond.field} ({value!r}) not in {items!r}" if matched else "")

    return (False, "")


def _scalar_eq(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return bool(left) is bool(right) and type(left) is type(right)
    return str(left).strip().lower() == str(right).strip().lower()


def _value_contains(container: Any, needle: Any) -> bool:
    if isinstance(container, dict):
        return str(needle) in container or any(
            _scalar_eq(v, needle) for v in container.values()
        )
    if isinstance(container, list):
        return any(_scalar_eq(item, needle) for item in container)
    return str(needle).lower() in str(container).lower()


def _compile_custom_rule(spec: CustomRuleSpec) -> tuple[RuleMetadata, RuleFunc]:
    steps = [spec.remediation] if isinstance(spec.remediation, str) else list(spec.remediation)
    metadata = RuleMetadata(
        rule_id=spec.id,
        title=spec.title,
        severity=spec.severity,
        provider=spec.provider,
        target_types=list(spec.match.resource_types),
        compliance=ComplianceMapping(
            owasp_llm=list(spec.owasp_llm),
            mitre_atlas=list(spec.mitre_atlas),
        ),
        description=spec.description,
        remediation=RemediationPatch(
            steps=steps,
            patch_snippet=spec.patch_snippet,
        ),
        is_chain_rule=False,
    )

    def _evaluator(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
        if not any(
            fnmatch.fnmatch(node.resource_type, pat)
            for pat in spec.match.resource_types
        ):
            return []

        evidences: list[str] = []

        # all_of: every condition must hold
        for cond in spec.match.all_of:
            ok, ev = _evaluate_condition(node, cond)
            if not ok:
                return []
            if ev:
                evidences.append(ev)

        # any_of: at least one condition must hold (if specified)
        if spec.match.any_of:
            any_evs: list[str] = []
            for cond in spec.match.any_of:
                ok, ev = _evaluate_condition(node, cond)
                if ok and ev:
                    any_evs.append(ev)
            if not any_evs:
                return []
            evidences.extend(any_evs)

        # none_of: none of these conditions may hold
        for cond in spec.match.none_of:
            ok, _ev = _evaluate_condition(node, cond)
            if ok:
                return []

        # Guard against empty matchers firing blindly on every resource
        if not spec.match.all_of and not spec.match.any_of and not spec.match.none_of:
            return []

        evidence_text = "; ".join(evidences) if evidences else f"matched custom rule {spec.id}"
        return [
            Finding(
                rule_id=metadata.rule_id,
                title=metadata.title,
                severity=metadata.severity,
                provider=node.provider if metadata.provider is CloudProvider.MULTI else metadata.provider,
                resource_id=node.id,
                resource_address=node.address,
                resource_type=node.resource_type,
                location=node.location,
                compliance=metadata.compliance,
                description=metadata.description,
                evidence=evidence_text,
                remediation=metadata.remediation,
            )
        ]

    return (metadata, _evaluator)


def load_custom_rules_from_dir(
    rules_dir: Path,
) -> list[tuple[RuleMetadata, RuleFunc]]:
    """Load and validate all YAML custom rules from a directory or single file."""
    if not rules_dir.exists():
        raise CustomRuleError(f"Custom rules path does not exist: {rules_dir}")

    yaml_files = (
        [rules_dir]
        if rules_dir.is_file()
        else sorted(
            p
            for p in rules_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
    )

    compiled: list[tuple[RuleMetadata, RuleFunc]] = []
    for file_path in yaml_files:
        try:
            raw_data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise CustomRuleError(f"Failed to parse custom rule file {file_path}: {exc}") from exc

        if raw_data is None:
            continue
        if not isinstance(raw_data, dict):
            raise CustomRuleError(
                f"Custom rule file {file_path} must contain a YAML mapping."
            )

        raw_rules: list[Any]
        if "rules" in raw_data and isinstance(raw_data["rules"], list):
            raw_rules = raw_data["rules"]
        else:
            raw_rules = [raw_data]

        for idx, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise CustomRuleError(
                    f"Custom rule entry #{idx} in {file_path} must be a YAML mapping."
                )
            try:
                spec = CustomRuleSpec.model_validate(item)
            except ValidationError as exc:
                raise CustomRuleError(
                    f"Invalid custom rule schema in {file_path} (entry #{idx}): {exc}"
                ) from exc
            compiled.append(_compile_custom_rule(spec))

    return compiled
