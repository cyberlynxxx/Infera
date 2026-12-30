"""Custom Policy-as-Code YAML rule loader (resource + graph-aware rules)."""

from __future__ import annotations

import fnmatch
import re
from collections import deque
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator

from infera.graph.analyzer import (
    is_gcp_notebook_public,
    is_publicly_exposed_workload,
    is_sagemaker_notebook_public,
)
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import EdgeType, InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.tf_resolver import is_unresolved
from infera.rules.registry import ChainRuleFunc, RuleFunc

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
    """Resource targeting and composable boolean condition combinators (v1 + v2)."""

    resource_types: list[str] = Field(min_length=1)
    all_of: list[MatchCondition] = Field(default_factory=list)
    any_of: list[MatchCondition] = Field(default_factory=list)
    none_of: list[MatchCondition] = Field(default_factory=list)
    all: list[MatchCondition | dict[str, Any]] = Field(default_factory=list)
    any: list[MatchCondition | dict[str, Any]] = Field(default_factory=list)
    not_: list[MatchCondition | dict[str, Any]] = Field(default_factory=list, alias="not")

    model_config = {"populate_by_name": True}


class GraphMatchSpec(BaseModel):
    """Multi-hop graph targeting for custom YAML attack-chain policies."""

    source_types: list[str] = Field(min_length=1)
    source_conditions: list[MatchCondition] = Field(default_factory=list)
    edge_types: list[str] = Field(default_factory=list)
    target_types: list[str] = Field(min_length=1)
    target_conditions: list[MatchCondition] = Field(default_factory=list)
    max_hops: int = Field(default=3, ge=1, le=8)
    require_exposure: bool = False


class CustomRuleSpec(BaseModel):
    """Strict Pydantic schema for a user-authored YAML security rule."""

    id: str = Field(min_length=3)
    title: str = Field(min_length=3)
    severity: Severity
    provider: CloudProvider = CloudProvider.MULTI
    owasp_llm: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    compliance_tags: dict[str, list[str]] = Field(default_factory=dict)
    description: str = Field(min_length=3)
    remediation: list[str] | str = Field(default_factory=list)
    patch_snippet: str = ""
    match: MatchSpec | None = None
    graph_match: GraphMatchSpec | None = None

    @model_validator(mode="after")
    def _validate_matcher(self) -> CustomRuleSpec:
        if self.match is None and self.graph_match is None:
            raise ValueError("Custom rule must define either 'match' or 'graph_match'.")
        return self


def resolve_field_path(node: ResourceNode, field_path: str) -> tuple[bool, Any]:
    """Resolve a dot-path expression against a ResourceNode."""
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


def _is_node_exposed(node: ResourceNode, graph: InfrastructureGraph) -> bool:
    if node.resource_type == "aws_sagemaker_notebook_instance":
        return is_sagemaker_notebook_public(node)
    if node.resource_type in {"google_workbench_instance", "google_notebooks_instance"}:
        return is_gcp_notebook_public(node)
    exposed, _ = is_publicly_exposed_workload(node, graph)
    return exposed


def _matches_types(resource_type: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(resource_type, pat) for pat in patterns)


def _eval_combinator_item(
    node: ResourceNode,
    item: MatchCondition | dict[str, Any],
) -> tuple[bool, str]:
    """Evaluate a leaf MatchCondition or nested boolean dict (`all`, `any`, `not`)."""
    if isinstance(item, MatchCondition):
        return _evaluate_condition(node, item)
    if not isinstance(item, dict):
        return (False, "")
    if "field" in item and "operator" in item:
        return _evaluate_condition(node, MatchCondition.model_validate(item))
    evs: list[str] = []
    if "all" in item and isinstance(item["all"], list):
        for sub in item["all"]:
            ok, ev = _eval_combinator_item(node, sub)
            if not ok:
                return (False, "")
            if ev:
                evs.append(ev)
    if "any" in item and isinstance(item["any"], list):
        sub_evs: list[str] = []
        for sub in item["any"]:
            ok, ev = _eval_combinator_item(node, sub)
            if ok and ev:
                sub_evs.append(ev)
        if not sub_evs:
            return (False, "")
        evs.extend(sub_evs)
    if "not" in item and isinstance(item["not"], list):
        for sub in item["not"]:
            ok, _ev = _eval_combinator_item(node, sub)
            if ok:
                return (False, "")
    matched = bool(item) and ("all" in item or "any" in item or "not" in item)
    return (matched, "; ".join(evs) if matched else "")


def _compile_resource_rule(spec: CustomRuleSpec) -> tuple[RuleMetadata, RuleFunc]:
    assert spec.match is not None
    match = spec.match
    steps = [spec.remediation] if isinstance(spec.remediation, str) else list(spec.remediation)
    owasp_list = list(dict.fromkeys([*spec.owasp_llm, *spec.compliance_tags.get("owasp_llm", [])]))
    atlas_list = list(dict.fromkeys([*spec.mitre_atlas, *spec.compliance_tags.get("mitre_atlas", [])]))
    metadata = RuleMetadata(
        rule_id=spec.id,
        title=spec.title,
        severity=spec.severity,
        provider=spec.provider,
        target_types=list(match.resource_types),
        compliance=ComplianceMapping(
            owasp_llm=owasp_list,
            mitre_atlas=atlas_list,
        ),
        description=spec.description,
        remediation=RemediationPatch(
            steps=steps,
            patch_snippet=spec.patch_snippet,
        ),
        is_chain_rule=False,
    )

    def _evaluator(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
        if not _matches_types(node.resource_type, match.resource_types):
            return []

        evidences: list[str] = []
        for cond in match.all_of:
            ok, ev = _evaluate_condition(node, cond)
            if not ok:
                return []
            if ev:
                evidences.append(ev)

        for item in match.all:
            ok, ev = _eval_combinator_item(node, item)
            if not ok:
                return []
            if ev:
                evidences.append(ev)

        if match.any_of:
            any_evs: list[str] = []
            for cond in match.any_of:
                ok, ev = _evaluate_condition(node, cond)
                if ok and ev:
                    any_evs.append(ev)
            if not any_evs:
                return []
            evidences.extend(any_evs)

        if match.any:
            any2_evs: list[str] = []
            for item in match.any:
                ok, ev = _eval_combinator_item(node, item)
                if ok and ev:
                    any2_evs.append(ev)
            if not any2_evs:
                return []
            evidences.extend(any2_evs)

        for cond in match.none_of:
            ok, _ev = _evaluate_condition(node, cond)
            if ok:
                return []

        for item in match.not_:
            ok, _ev = _eval_combinator_item(node, item)
            if ok:
                return []

        if not (match.all_of or match.any_of or match.none_of or match.all or match.any or match.not_):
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


def _compile_graph_rule(spec: CustomRuleSpec) -> tuple[RuleMetadata, ChainRuleFunc]:
    assert spec.graph_match is not None
    gm = spec.graph_match
    steps = [spec.remediation] if isinstance(spec.remediation, str) else list(spec.remediation)
    allowed_edges: set[EdgeType] | None = None
    if gm.edge_types:
        parsed_edges: set[EdgeType] = set()
        for raw_e in gm.edge_types:
            try:
                parsed_edges.add(EdgeType(raw_e.strip().lower()))
            except ValueError as exc:
                raise CustomRuleError(
                    f"Invalid edge_type '{raw_e}' in custom rule '{spec.id}'."
                ) from exc
        allowed_edges = parsed_edges

    metadata = RuleMetadata(
        rule_id=spec.id,
        title=spec.title,
        severity=spec.severity,
        provider=spec.provider,
        target_types=list(gm.source_types),
        compliance=ComplianceMapping(
            owasp_llm=list(spec.owasp_llm),
            mitre_atlas=list(spec.mitre_atlas),
        ),
        description=spec.description,
        remediation=RemediationPatch(
            steps=steps,
            patch_snippet=spec.patch_snippet,
        ),
        is_chain_rule=True,
    )

    def _chain_eval(graph: InfrastructureGraph) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for src in graph.nodes.values():
            if not _matches_types(src.resource_type, gm.source_types):
                continue
            if gm.require_exposure and not _is_node_exposed(src, graph):
                continue
            if not all(_evaluate_condition(src, c)[0] for c in gm.source_conditions):
                continue

            # Bounded BFS up to gm.max_hops
            queue: deque[tuple[str, list[str], list[str]]] = deque(
                [(src.id, [src.address], [])]
            )
            visited: set[str] = {src.id}
            while queue:
                cur_id, path_addrs, path_edges = queue.popleft()
                if len(path_edges) >= gm.max_hops:
                    continue
                for edge in graph.outgoing(cur_id, allowed_edges):
                    nxt_id = edge.target_id
                    nxt = graph.nodes.get(nxt_id)
                    if nxt is None or nxt_id in visited:
                        continue
                    cur_addr = graph.nodes[cur_id].address
                    nxt_addrs = [*path_addrs, nxt.address]
                    nxt_edges = [*path_edges, f"{cur_addr} --{edge.edge_type.value}--> {nxt.address}"]
                    if _matches_types(nxt.resource_type, gm.target_types) and all(
                        _evaluate_condition(nxt, c)[0] for c in gm.target_conditions
                    ):
                        key = (src.id, nxt.id)
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                Finding(
                                    rule_id=metadata.rule_id,
                                    title=metadata.title,
                                    severity=metadata.severity,
                                    provider=src.provider if metadata.provider is CloudProvider.MULTI else metadata.provider,
                                    resource_id=src.id,
                                    resource_address=src.address,
                                    resource_type=src.resource_type,
                                    location=src.location,
                                    compliance=metadata.compliance,
                                    description=metadata.description,
                                    evidence=f"Graph path: {' -> '.join(nxt_addrs)}",
                                    remediation=metadata.remediation,
                                    chain_nodes=nxt_addrs,
                                    chain_edges=nxt_edges,
                                )
                            )
                    visited.add(nxt_id)
                    queue.append((nxt_id, nxt_addrs, nxt_edges))
        return findings

    return (metadata, _chain_eval)


def _compile_custom_rule(spec: CustomRuleSpec) -> tuple[RuleMetadata, RuleFunc | ChainRuleFunc]:
    if spec.graph_match is not None and spec.match is None:
        return _compile_graph_rule(spec)
    return _compile_resource_rule(spec)


def load_custom_rules_from_dir(
    rules_dir: Path,
) -> list[tuple[RuleMetadata, RuleFunc | ChainRuleFunc]]:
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

    compiled: list[tuple[RuleMetadata, RuleFunc | ChainRuleFunc]] = []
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


class CustomRuleTestCaseResult(BaseModel):
    """Single TP/TN fixture assertion result for `infera test-rules`."""

    rule_id: str
    fixture_path: str
    expected_hit: bool
    actual_hits: int
    passed: bool


class CustomRuleTestReport(BaseModel):
    """Aggregated scorecard for custom YAML rule testing."""

    rules_loaded: int
    total_cases: int
    passed_cases: int
    failed_cases: int
    all_passed: bool
    cases: list[CustomRuleTestCaseResult] = Field(default_factory=list)


def run_custom_rule_tests(
    rules_dir: Path,
    fixtures_dir: Path | None = None,
) -> CustomRuleTestReport:
    """Execute automated TP/TN unit tests for custom YAML rules."""
    from infera.engine.runner import ScanRunner
    from infera.rules.registry import RuleRegistry

    compiled = load_custom_rules_from_dir(rules_dir)
    fx_root = fixtures_dir if fixtures_dir is not None else (rules_dir / "fixtures")
    if not fx_root.exists():
        raise CustomRuleError(f"Custom rule fixtures directory does not exist: {fx_root}")

    registry = RuleRegistry()
    rule_ids: list[str] = []
    for meta, evaluator in compiled:
        rule_ids.append(meta.rule_id)
        if meta.is_chain_rule:
            registry.register_chain_rule(meta, evaluator)  # type: ignore[arg-type]
        else:
            registry.register_rule(meta, evaluator)  # type: ignore[arg-type]

    runner = ScanRunner(registry=registry)
    cases: list[CustomRuleTestCaseResult] = []
    for rid in rule_ids:
        sub = fx_root / rid
        candidates: list[tuple[Path, bool]] = []
        if sub.is_dir():
            for p in sorted(sub.iterdir()):
                if not p.is_file():
                    continue
                low = p.stem.lower()
                if "vuln" in low or low.endswith("_tp") or low == "tp":
                    candidates.append((p, True))
                elif "secure" in low or "safe" in low or low.endswith("_tn") or low == "tn":
                    candidates.append((p, False))
        else:
            for p in sorted(fx_root.glob(f"{rid}.*")):
                if not p.is_file():
                    continue
                low = p.name.lower()
                if ".tp." in low:
                    candidates.append((p, True))
                elif ".tn." in low:
                    candidates.append((p, False))

        for fpath, expect_hit in candidates:
            res = runner.scan(fpath)
            hits = sum(1 for f in res.active_findings if f.rule_id == rid)
            ok = (hits > 0) if expect_hit else (hits == 0)
            cases.append(
                CustomRuleTestCaseResult(
                    rule_id=rid,
                    fixture_path=fpath.as_posix(),
                    expected_hit=expect_hit,
                    actual_hits=hits,
                    passed=ok,
                )
            )

    passed = sum(1 for c in cases if c.passed)
    failed = len(cases) - passed
    return CustomRuleTestReport(
        rules_loaded=len(compiled),
        total_cases=len(cases),
        passed_cases=passed,
        failed_cases=failed,
        all_passed=(failed == 0 and len(cases) > 0),
        cases=cases,
    )


def render_custom_rule_test_terminal(report: CustomRuleTestReport) -> str:
    """Render `infera test-rules` pass/fail scorecard."""
    import io

    from rich import box
    from rich.console import Console
    from rich.table import Table

    buf = io.StringIO()
    console = Console(file=buf, width=110, legacy_windows=True)
    table = Table(
        title=f"Infera Custom Rule Tests ({report.passed_cases}/{report.total_cases} passed, {report.rules_loaded} rules)",
        box=box.ASCII,
    )
    table.add_column("Rule ID", width=14)
    table.add_column("Expect", width=10)
    table.add_column("Hits", width=6)
    table.add_column("Status", width=8)
    table.add_column("Fixture", overflow="fold")
    for c in report.cases:
        status = "[bold green]PASS[/bold green]" if c.passed else "[bold red]FAIL[/bold red]"
        expect_txt = "TP (>0)" if c.expected_hit else "TN (0)"
        table.add_row(c.rule_id, expect_txt, str(c.actual_hits), status, Path(c.fixture_path).name)
    console.print(table)
    return buf.getvalue()
