"""Tests for v2.0 enterprise engines: Blast Radius, Chokepoints, Baselines, Git-Diff, Compliance, Auto-Fix."""

from __future__ import annotations

from pathlib import Path

import pytest

from infera.compliance import evaluate_compliance, render_compliance_report
from infera.engine.autofix import run_autofix
from infera.engine.baseline import create_baseline, load_baseline
from infera.engine.git_diff import GitDiffError, get_git_changed_files
from infera.engine.runner import ScanRunner
from infera.rules import build_default_registry


def test_blast_radius_and_chokepoints(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    br = result.blast_radius
    assert br.score >= 40
    assert br.grade in {"A", "B", "C", "D", "F"}
    assert br.total_chains >= 3
    assert len(br.chokepoints) >= 1
    top = br.chokepoints[0]
    assert top.chains_broken >= 1
    assert 0 < top.reduction_pct <= 100.0
    assert "attack-path reduction" in top.summary


def test_baseline_suppresses_legacy_and_catches_new_findings(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        """resource "azurerm_cognitive_account" "oai" {
  name                = "oai"
  location            = "eastus"
  resource_group_name = "rg"
  kind                = "OpenAI"
  sku_name            = "S0"
}
""",
        encoding="utf-8",
    )
    runner = ScanRunner()
    initial = runner.scan(tmp_path)
    assert len(initial.active_findings) > 0

    bl_path = tmp_path / ".infera-baseline.json"
    create_baseline(initial.active_findings, bl_path)
    bl = load_baseline(bl_path)

    # Shift line numbers down with leading comments; baseline fingerprint must remain stable.
    tf.write_text("\n\n# harmless comment\n" + tf.read_text(encoding="utf-8"), encoding="utf-8")
    after_bl = runner.scan(tmp_path, baseline=bl)
    assert len(after_bl.active_findings) == 0
    assert len(after_bl.baselined_findings) == len(initial.active_findings)

    # Introduce a brand-new vulnerable resource; must be flagged as active.
    tf.write_text(
        tf.read_text(encoding="utf-8")
        + '\nresource "azurerm_search_service" "new_rag" {\n  name = "new-rag"\n  location = "eastus"\n  resource_group_name = "rg"\n  sku = "standard"\n}\n',
        encoding="utf-8",
    )
    with_new = runner.scan(tmp_path, baseline=bl)
    assert any(f.rule_id == "INF-AZR-006" for f in with_new.active_findings)


def test_git_diff_invalid_ref_raises(tmp_path: Path) -> None:
    with pytest.raises(GitDiffError):
        get_git_changed_files(tmp_path, "nonexistent-ref-xyz")


def test_compliance_engine_all_5_frameworks(fixtures_dir: Path) -> None:
    registry = build_default_registry()
    result = ScanRunner(registry=registry).scan(fixtures_dir / "aws_vulnerable.tf")
    report = evaluate_compliance(result, registry, framework="all")
    assert len(report.frameworks) == 5
    keys = {fw.framework_key for fw in report.frameworks}
    assert keys == {"owasp", "atlas", "nist", "eu-ai-act", "iso42001"}
    for fw in report.frameworks:
        assert fw.total_controls > 0
        assert 0.0 <= fw.pass_percentage <= 100.0
    assert "OWASP LLM Top 10" in render_compliance_report(report, "markdown")
    assert "<!DOCTYPE html>" in render_compliance_report(report, "html")


def test_autofix_dry_run_and_apply_reduces_findings(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        """resource "azurerm_cognitive_account" "oai" {
  name                          = "oai"
  location                      = "eastus"
  resource_group_name           = "rg"
  kind                          = "OpenAI"
  sku_name                      = "S0"
  public_network_access_enabled = true
}
""",
        encoding="utf-8",
    )
    dry = run_autofix(tmp_path, apply=False)
    assert dry.applied is False
    assert dry.fixed_findings >= 1
    assert "public_network_access_enabled = false" in dry.unified_diff
    # Dry-run must not modify file on disk.
    assert "public_network_access_enabled = true" in tf.read_text(encoding="utf-8")

    applied = run_autofix(tmp_path, apply=True)
    assert applied.applied is True
    assert "main.tf" in applied.files_modified
    assert applied.files_rolled_back == []
    assert applied.after_findings < applied.before_findings
    assert "public_network_access_enabled = false" in tf.read_text(encoding="utf-8")
