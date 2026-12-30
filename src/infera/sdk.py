"""Public typed Python SDK for programmatic Infera security analysis."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from infera.bom import generate_ai_bom as _generate_ai_bom
from infera.config import InferaConfig, load_config
from infera.engine.gate import PolicyGateConfig, evaluate_policy_gate
from infera.engine.gate import PolicyGateResult as GateResult
from infera.engine.runner import ScanResult, ScanRunner
from infera.graph.query import GraphQueryResult, run_graph_query
from infera.graph.simulator import SimulationResult, simulate_remediation
from infera.models.finding import Severity


class BomResult(BaseModel):
    """Typed wrapper around a CycloneDX 1.6 AI-BOM document."""

    bom_format: str = "CycloneDX"
    spec_version: str = "1.6"
    component_count: int = 0
    document: dict[str, Any] = Field(default_factory=dict)


def _normalize_targets(path: str | Path | Sequence[str | Path]) -> list[Path]:
    if isinstance(path, (str, Path)):
        return [Path(path)]
    return [Path(p) for p in path]


def scan(
    path: str | Path | Sequence[str | Path],
    *,
    config_path: str | Path | None = None,
    min_severity: Severity | None = None,
    include_chains: bool = True,
    workers: int = 1,
    use_cache: bool = False,
    cache_dir: str | Path | None = None,
    scan_git_history: int = 0,
) -> ScanResult:
    """Run a deterministic offline scan and return a typed `ScanResult`."""
    targets = _normalize_targets(path)
    cfg = (
        load_config(config_path=Path(config_path), start_dir=targets[0])
        if config_path is not None
        else InferaConfig()
    )
    target_arg: Path | list[Path] = targets[0] if len(targets) == 1 else targets
    return ScanRunner().scan(
        target_arg,
        config=cfg,
        min_severity=min_severity,
        include_chains=include_chains,
        workers=workers,
        use_cache=use_cache,
        cache_dir=Path(cache_dir) if cache_dir is not None else None,
        scan_git_history=scan_git_history,
    )


def simulate(
    result: ScanResult,
    *,
    fix_nodes: list[str] | None = None,
    fix_rules: list[str] | None = None,
    top_chokepoints: int = 0,
    optimal_k: int = 0,
) -> SimulationResult:
    """Run an in-memory What-If remediation simulation against a `ScanResult`."""
    return simulate_remediation(
        result,
        fix_nodes=fix_nodes,
        fix_rules=fix_rules,
        top_chokepoints=top_chokepoints,
        optimal_k=optimal_k,
    )


def generate_bom(
    target_or_result: str | Path | Sequence[str | Path] | ScanResult,
) -> BomResult:
    """Generate a typed CycloneDX 1.6 AI-BOM from a path or existing `ScanResult`."""
    if isinstance(target_or_result, ScanResult):
        res = target_or_result
        doc = _generate_ai_bom(res)
    else:
        targets = _normalize_targets(target_or_result)
        res = scan(targets)
        doc = _generate_ai_bom(res, target_paths=targets)
    comps = doc.get("components", [])
    return BomResult(
        bom_format=str(doc.get("bomFormat", "CycloneDX")),
        spec_version=str(doc.get("specVersion", "1.6")),
        component_count=len(comps) if isinstance(comps, list) else 0,
        document=doc,
    )


def evaluate_gate(
    target_or_result: str | Path | list[str | Path] | ScanResult,
    *,
    max_blast_radius: int | None = None,
    fail_on_severity: Severity | None = Severity.HIGH,
    fail_on_chains: bool = False,
    block_escalation: bool = False,
) -> GateResult:
    """Evaluate deterministic CI policy gate criteria and return a typed `GateResult`."""
    res = target_or_result if isinstance(target_or_result, ScanResult) else scan(target_or_result)
    policy = PolicyGateConfig(
        max_blast_radius=max_blast_radius,
        fail_on_severity=fail_on_severity,
        fail_on_chains=fail_on_chains,
        block_escalation=block_escalation,
    )
    return evaluate_policy_gate(res, policy)


def query_graph(
    target_or_result: str | Path | list[str | Path] | ScanResult,
    expr: str,
) -> GraphQueryResult:
    """Run an offline path or node-filter query against the infrastructure graph."""
    res = target_or_result if isinstance(target_or_result, ScanResult) else scan(target_or_result)
    return run_graph_query(res, expr)


__all__ = [
    "BomResult",
    "GateResult",
    "GraphQueryResult",
    "ScanResult",
    "SimulationResult",
    "evaluate_gate",
    "generate_bom",
    "query_graph",
    "scan",
    "simulate",
]
