"""Tests for v5.5.1 exact graph optimizer, SHA-256 cache, parallel determinism, and bench CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from infera.cli import app
from infera.engine.cache import ParseCache
from infera.engine.runner import ScanRunner
from infera.graph.blast_radius import analyze_blast_radius
from infera.graph.optimizer import (
    compute_betweenness_centrality,
    compute_dominators,
)
from infera.graph.simulator import simulate_remediation
from infera.models.finding import ComplianceMapping, Finding, RemediationPatch, Severity
from infera.models.graph import EdgeType, InfrastructureGraph, NodeRole, ResourceEdge
from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource

runner = CliRunner()


def _mk_node(nid: str, addr: str, rtype: str) -> ResourceNode:
    return ResourceNode(
        id=nid,
        address=addr,
        resource_type=rtype,
        name=addr.split(".")[-1],
        provider=CloudProvider.AWS,
        source=ResourceSource.TERRAFORM,
        location=FileLocation(file_path="main.tf", start_line=1, end_line=1),
    )


def _mk_chain(rule_id: str, node_addrs: list[str], res_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Chain {rule_id}",
        severity=Severity.CRITICAL,
        provider=CloudProvider.AWS,
        resource_id=res_id,
        resource_address=node_addrs[0],
        resource_type="aws_sagemaker_notebook_instance",
        location=FileLocation(file_path="main.tf", start_line=1, end_line=1),
        compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
        description="test chain",
        evidence="test",
        remediation=RemediationPatch(),
        chain_nodes=node_addrs,
    )


def test_exact_optimizer_beats_greedy_on_overlapping_chains() -> None:
    """Exact hitting-set picks {L, R} covering all 4 chains vs greedy picking {M} first."""
    g = InfrastructureGraph()
    for name in ("M", "L", "R", "C1", "C2", "C3", "C4"):
        g.add_node(_mk_node(name, f"node.{name}", "aws_iam_role"))
    g.add_edge(ResourceEdge(source_id="L", target_id="C1", edge_type=EdgeType.REFERENCES, label="e"))
    g.add_edge(ResourceEdge(source_id="L", target_id="C2", edge_type=EdgeType.REFERENCES, label="e"))
    g.add_edge(ResourceEdge(source_id="R", target_id="C3", edge_type=EdgeType.REFERENCES, label="e"))
    g.add_edge(ResourceEdge(source_id="R", target_id="C4", edge_type=EdgeType.REFERENCES, label="e"))

    # M hits 3 chains (C1, C2, C3), L hits (C1, C2), R hits (C3, C4).
    # Optimal k=2 cover is {L, R} = 4/4 chains, whereas naive greedy frequency picks {M, R} (wait: also 4)
    # Use 6 chains where greedy picks M (4 chains: 1,2,3,4) leaving (5,6) requiring 2 more fixes -> total 3!
    # Exact k=2 is {L (1,2,5), R (3,4,6)} = 6/6 in 2 fixes!
    chains = [
        _mk_chain("INF-CHN-001", ["node.M", "node.L", "node.C1"], "M"),
        _mk_chain("INF-CHN-002", ["node.M", "node.L", "node.C2"], "M"),
        _mk_chain("INF-CHN-003", ["node.M", "node.R", "node.C3"], "M"),
        _mk_chain("INF-CHN-004", ["node.M", "node.R", "node.C4"], "M"),
        _mk_chain("INF-CHN-005", ["node.L", "node.C1"], "L"),
        _mk_chain("INF-CHN-006", ["node.R", "node.C3"], "R"),
    ]
    br = analyze_blast_radius(g, chains)
    assert len(br.optimal_plan) == 2
    assert {s.node_address for s in br.optimal_plan} == {"node.L", "node.R"}
    assert br.optimal_plan[-1].cumulative_chains_broken == 6
    assert br.optimal_plan[-1].cumulative_reduction_pct == 100.0
    assert br.risk_curve[0].chains_remaining == 6
    assert br.risk_curve[-1].chains_remaining == 0

    bc = compute_betweenness_centrality(g)
    assert isinstance(bc, dict)
    doms, cov = compute_dominators(g, {"L": NodeRole.ENTRY_POINT, "R": NodeRole.ENTRY_POINT})
    assert isinstance(doms, dict)
    assert cov["L"] >= 1


def test_risk_curve_matches_simulate_optimal_k() -> None:
    examples = Path(__file__).resolve().parent.parent / "examples"
    res = ScanRunner().scan(examples)
    curve = res.blast_radius.risk_curve
    assert len(curve) >= 2
    for pt in curve[1:]:
        sim = simulate_remediation(res, optimal_k=pt.step)
        assert sim.after_score == pt.score
        assert sim.after_chains == pt.chains_remaining
        assert sim.crown_jewels_protected == pt.crown_jewels_protected


def test_sha256_cache_hits_invalidation_and_parallel_determinism(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_sagemaker_notebook_instance" "nb" {\n'
        '  name = "nb"\n'
        '  role_arn = "arn:aws:iam::123456789012:role/r"\n'
        '  instance_type = "ml.t3.medium"\n'
        '  direct_internet_access = "Enabled"\n'
        '}\n',
        encoding="utf-8",
    )
    cache_dir = tmp_path / ".infera-cache"
    scan_runner = ScanRunner()
    cold = scan_runner.scan(tmp_path, use_cache=True, cache_dir=cache_dir, workers=1)
    assert (cache_dir / "v5.json").is_file()
    warm = scan_runner.scan(tmp_path, use_cache=True, cache_dir=cache_dir, workers=2)
    assert [f.fingerprint for f in cold.findings] == [f.fingerprint for f in warm.findings]

    pc = ParseCache(cache_dir)
    assert pc._entries  # populated

    # Modify file -> SHA-256 invalidates entry cleanly.
    tf.write_text(
        'resource "aws_sagemaker_notebook_instance" "nb" {\n'
        '  name = "nb"\n'
        '  role_arn = "arn:aws:iam::123456789012:role/r"\n'
        '  instance_type = "ml.t3.medium"\n'
        '  direct_internet_access = "Disabled"\n'
        '  kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/abc"\n'
        '}\n',
        encoding="utf-8",
    )
    updated = scan_runner.scan(tmp_path, use_cache=True, cache_dir=cache_dir)
    assert len(updated.active_findings) < len(cold.active_findings)


def test_bench_and_simulate_optimal_cli() -> None:
    examples = Path(__file__).resolve().parent.parent / "examples"
    bm_res = runner.invoke(app, ["bench", str(examples), "--runs", "2", "--format", "json"])
    assert bm_res.exit_code == 0
    payload = json.loads(bm_res.output)
    assert payload["scanned_files"] > 0
    assert payload["cold_ms"] >= 0
    assert payload["warm_p50_ms"] >= 0
    assert payload["peak_memory_mib"] > 0

    sim_res = runner.invoke(app, ["simulate", str(examples), "--optimal", "3", "--format", "json"])
    assert sim_res.exit_code == 0
    sim_data = json.loads(sim_res.output)
    assert len(sim_data["applied_node_fixes"]) == 3
    assert sim_data["chains_broken"] > 0
