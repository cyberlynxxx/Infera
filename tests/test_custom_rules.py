"""Tests for the Custom Policy-as-Code YAML rule engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from infera.engine.runner import ScanRunner
from infera.rules import build_default_registry
from infera.rules.custom_loader import CustomRuleError, load_custom_rules_from_dir


def test_example_custom_rules_true_positives_and_negatives(tmp_path: Path) -> None:
    rules_dir = Path(__file__).parent.parent / "examples" / "custom_rules"
    registry = build_default_registry()
    for meta, evaluator in load_custom_rules_from_dir(rules_dir):
        if meta.is_chain_rule:
            registry.register_chain_rule(meta, evaluator)  # type: ignore[arg-type]
        else:
            registry.register_rule(meta, evaluator)  # type: ignore[arg-type]

    vuln_tf = tmp_path / "vuln.tf"
    vuln_tf.write_text(
        """resource "azurerm_cognitive_account" "bad_region" {
  name                = "bad-openai"
  location            = "australiaeast"
  resource_group_name = "rg"
  kind                = "OpenAI"
  sku_name            = "S0"
}
""",
        encoding="utf-8",
    )
    vuln_res = ScanRunner(registry=registry).scan(vuln_tf, include_chains=False)
    vuln_ids = {f.rule_id for f in vuln_res.active_findings}
    assert {"ORG-AI-001", "ORG-AI-002"}.issubset(vuln_ids)

    sec_tf = tmp_path / "secure.tf"
    sec_tf.write_text(
        """resource "azurerm_cognitive_account" "good_region" {
  name                = "good-openai"
  location            = "eastus"
  resource_group_name = "rg"
  kind                = "OpenAI"
  sku_name            = "S0"
  tags = {
    CostCenter = "AI-101"
    Owner      = "sec@example.com"
  }
}
""",
        encoding="utf-8",
    )
    sec_res = ScanRunner(registry=registry).scan(sec_tf, include_chains=False)
    sec_ids = {f.rule_id for f in sec_res.active_findings}
    assert "ORG-AI-001" not in sec_ids
    assert "ORG-AI-002" not in sec_ids


def test_custom_rule_schema_validation_error(tmp_path: Path) -> None:
    bad_rule = tmp_path / "invalid.yml"
    bad_rule.write_text(
        """id: BAD-001
title: Missing operator value
severity: high
description: Should fail schema validation
match:
  resource_types:
    - aws_s3_bucket
  all_of:
    - field: properties.bucket
      operator: regex
      value: "[unclosed"
""",
        encoding="utf-8",
    )
    with pytest.raises(CustomRuleError):
        load_custom_rules_from_dir(bad_rule)
