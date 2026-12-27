"""Tests for What-If simulator, kill-chain narratives, multi-repo correlation, graph YAML rules, and policy packs."""

from __future__ import annotations

from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.graph.simulator import (
    render_simulation_json,
    render_simulation_terminal,
    simulate_remediation,
)
from infera.rules import build_default_registry
from infera.rules.custom_loader import load_custom_rules_from_dir
from infera.rules.packs import POLICY_PACKS, compute_disabled_for_packs, resolve_pack_rule_ids


def test_what_if_simulator_reduces_blast_radius(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    assert result.blast_radius.score > 0
    assert len(result.attack_chain_findings) > 0

    sim = simulate_remediation(result, top_chokepoints=1)
    assert sim.after_score <= sim.before_score
    assert sim.chains_broken >= 1
    assert sim.findings_resolved >= 1
    assert sim.applied_node_fixes

    term = render_simulation_terminal(sim)
    assert "What-If Blast Radius Simulation" in term
    assert "Blast Radius Score" in term
    assert '"reduction_pct"' in render_simulation_json(sim)


def test_kill_chain_narratives_generated(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    assert len(result.narratives) == len(result.attack_chain_findings)
    n0 = result.narratives[0]
    assert n0.chain_rule_id.startswith("INF-CHN-")
    assert len(n0.phases) >= 2
    assert len(n0.blue_team_checks) >= 1


def test_multi_repo_correlation_detects_chain_014(tmp_path: Path) -> None:
    repo_app = tmp_path / "repo_app"
    repo_infra = tmp_path / "repo_infra"
    repo_app.mkdir()
    repo_infra.mkdir()

    (repo_app / "client.py").write_text(
        'from openai import OpenAI\nAPI_KEY = "sk-1234567890abcdefghijklmnop"\nclient = OpenAI(base_url="http://qdrant-shared:6333")\n',
        encoding="utf-8",
    )
    (repo_infra / "qdrant.yaml").write_text(
        """
apiVersion: v1
kind: Service
metadata:
  name: qdrant-shared
spec:
  type: ClusterIP
  ports:
    - port: 6333
""".lstrip(),
        encoding="utf-8",
    )

    result = ScanRunner().scan([repo_app, repo_infra])
    assert any(f.rule_id == "INF-CHN-014" for f in result.active_findings)
    assert len({n.repo_root for n in result.graph.nodes.values() if n.repo_root}) == 2


def test_graph_aware_custom_yaml_rule(fixtures_dir: Path) -> None:
    custom_file = Path(__file__).resolve().parent.parent / "examples" / "custom_rules" / "org_ai_003_public_to_storage_graph.yml"
    loaded = load_custom_rules_from_dir(custom_file)
    assert len(loaded) == 1
    meta, evaluator = loaded[0]
    assert meta.rule_id == "ORG-AI-003"
    assert meta.is_chain_rule is True

    reg = build_default_registry()
    reg.register_chain_rule(meta, evaluator)  # type: ignore[arg-type]
    vuln_res = ScanRunner(registry=reg).scan(fixtures_dir / "aws_vulnerable.tf")
    assert any(f.rule_id == "ORG-AI-003" for f in vuln_res.active_findings)

    sec_res = ScanRunner(registry=reg).scan(fixtures_dir / "aws_secure.tf")
    assert not any(f.rule_id == "ORG-AI-003" for f in sec_res.active_findings)


def test_policy_packs_filter_rules(fixtures_dir: Path) -> None:
    assert "eu-ai-act-high-risk" in POLICY_PACKS
    assert "zero-trust-agentic" in POLICY_PACKS
    assert "finops-gpu" in POLICY_PACKS

    all_ids = {r.rule_id for r in build_default_registry().get_all_metadata()}
    finops_ids = resolve_pack_rule_ids(["finops-gpu"])
    disabled = compute_disabled_for_packs(all_ids, ["finops-gpu"])
    assert finops_ids.isdisjoint(disabled)

    res = ScanRunner().scan(
        fixtures_dir / "aws_vulnerable.tf",
        extra_disabled_rules=disabled,
    )
    assert all(f.rule_id in finops_ids for f in res.active_findings)
