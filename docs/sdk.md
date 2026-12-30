# Python SDK

`infera` ships a PEP 561 typed Python API (`src/infera/py.typed`) re-exported from the top-level package.

## Quick Example

```python
from infera import (
    evaluate_gate,
    generate_bom,
    query_graph,
    scan,
    simulate,
)
from infera.models.finding import Severity

result = scan("examples/vulnerable_aws_rag", use_cache=True, workers=4)
print(result.blast_radius.score, result.blast_radius.grade, len(result.active_findings))

sim = simulate(result, optimal_k=3)
print(f"Chains broken: {sim.chains_broken}, Score: {sim.before_score} -> {sim.after_score}")

bom = generate_bom(result)
print(f"CycloneDX {bom.spec_version}: {bom.component_count} components")

gate = evaluate_gate(result, max_blast_radius=50, fail_on_severity=Severity.HIGH)
assert not gate.passed

q = query_graph(result, "entry -> * -> crown_jewel")
print(f"Matched paths: {len(q.matched_paths)}")
```

## Public Functions

| Function | Returns | Purpose |
| :--- | :--- | :--- |
| `scan(path, *, config_path, min_severity, include_chains, workers, use_cache, cache_dir, scan_git_history)` | `ScanResult` | Run deterministic offline scan on one or more paths. |
| `simulate(result, *, fix_nodes, fix_rules, top_chokepoints, optimal_k)` | `SimulationResult` | In-memory What-If simulation against a `ScanResult`. |
| `generate_bom(target_or_result)` | `BomResult` | Typed CycloneDX 1.6 AI-BOM wrapper (`.document` holds raw JSON dict). |
| `evaluate_gate(target_or_result, *, max_blast_radius, fail_on_severity, fail_on_chains, block_escalation)` | `GateResult` | Evaluate deterministic CI policy gate criteria. |
| `query_graph(target_or_result, expr)` | `GraphQueryResult` | Execute offline path or node-filter queries against the graph. |

All result models are strict Pydantic v2 models (`model_dump(mode="json")` is safe for CI serialization).
