"""Tests for v5.5.1 public typed Python SDK, Policy Engine v2 combinators, and `infera test-rules`."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

import infera
from infera.cli import app
from infera.engine.runner import ScanRunner
from infera.models.finding import Severity
from infera.rules.custom_loader import load_custom_rules_from_dir
from infera.rules.registry import RuleRegistry

runner = CliRunner()


def test_public_typed_python_sdk_exports() -> None:
    examples = Path(__file__).resolve().parent.parent / "examples"
    res = infera.scan(examples / "vulnerable_aws_rag")
    assert isinstance(res, infera.ScanResult)
    assert res.active_findings

    sim = infera.simulate(res, optimal_k=2)
    assert isinstance(sim, infera.SimulationResult)
    assert sim.before_chains >= sim.after_chains

    bom = infera.generate_bom(res)
    assert isinstance(bom, infera.BomResult)
    assert bom.spec_version == "1.6"
    assert bom.component_count > 0

    gate = infera.evaluate_gate(res, max_blast_radius=50, fail_on_severity=Severity.HIGH)
    assert isinstance(gate, infera.GateResult)
    assert gate.passed is False

    qr = infera.query_graph(res, "entry -> * -> crown_jewel")
    assert isinstance(qr, infera.GraphQueryResult)
    assert len(qr.matched_nodes) >= 1 or len(qr.matched_paths) >= 1


def test_policy_engine_v2_nested_combinators_and_compliance_tags(tmp_path: Path) -> None:
    rule_yaml = tmp_path / "combo.yml"
    rule_yaml.write_text(
        "id: ORG-V2-001\n"
        "title: Unprotected Azure AI outside eastus\n"
        "severity: high\n"
        "provider: azure\n"
        "compliance_tags:\n"
        "  owasp_llm: [LLM06]\n"
        "  mitre_atlas: [AML.T0040]\n"
        "description: Demo composable boolean policy.\n"
        "match:\n"
        "  resource_types: [azurerm_cognitive_account]\n"
        "  all:\n"
        "    - any:\n"
        "        - field: properties.public_network_access_enabled\n"
        "          operator: equals\n"
        "          value: true\n"
        "        - field: properties.local_auth_enabled\n"
        "          operator: equals\n"
        "          value: true\n"
        "    - not:\n"
        "        - field: properties.location\n"
        "          operator: equals\n"
        "          value: eastus\n",
        encoding="utf-8",
    )
    vuln = tmp_path / "vuln.tf"
    vuln.write_text(
        'resource "azurerm_cognitive_account" "a" {\n'
        '  name = "a"\n  location = "westeurope"\n  resource_group_name = "rg"\n'
        '  kind = "OpenAI"\n  sku_name = "S0"\n  public_network_access_enabled = true\n}\n',
        encoding="utf-8",
    )
    safe = tmp_path / "safe.tf"
    safe.write_text(
        'resource "azurerm_cognitive_account" "b" {\n'
        '  name = "b"\n  location = "eastus"\n  resource_group_name = "rg"\n'
        '  kind = "OpenAI"\n  sku_name = "S0"\n  public_network_access_enabled = true\n}\n',
        encoding="utf-8",
    )

    compiled = load_custom_rules_from_dir(rule_yaml)
    assert len(compiled) == 1
    meta, fn = compiled[0]
    assert meta.compliance.owasp_llm == ["LLM06"]
    reg = RuleRegistry()
    reg.register_rule(meta, fn)  # type: ignore[arg-type]
    sr = ScanRunner(registry=reg)
    assert len(sr.scan(vuln).active_findings) == 1
    assert len(sr.scan(safe).active_findings) == 0


def test_infera_test_rules_cli_passes_on_bundled_custom_rules() -> None:
    custom_dir = Path(__file__).resolve().parent.parent / "examples" / "custom_rules"
    res = runner.invoke(app, ["test-rules", str(custom_dir), "--format", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["all_passed"] is True
    assert data["total_cases"] == 6
    assert data["passed_cases"] == 6
