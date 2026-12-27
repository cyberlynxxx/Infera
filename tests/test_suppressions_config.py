"""Tests for `.infera.yml` configuration loading, expiry enforcement, and inline ignores."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from infera.config import ConfigError, InferaConfig, SuppressionEntry, load_config
from infera.engine.runner import ScanRunner


def test_inline_ignore_with_and_without_reason(tmp_path: Path) -> None:
    tf = tmp_path / "nb.tf"
    tf.write_text(
        """# infera:ignore INF-AWS-002 reason="Isolated ephemeral research sandbox"
resource "aws_sagemaker_notebook_instance" "sandbox" {
  name          = "sandbox"
  instance_type = "ml.t3.medium"
  role_arn      = "arn:aws:iam::123456789012:role/ml"
}

# infera:ignore INF-AWS-001
resource "aws_sagemaker_notebook_instance" "no_reason" {
  name          = "no-reason"
  instance_type = "ml.t3.medium"
  role_arn      = "arn:aws:iam::123456789012:role/ml"
}
""",
        encoding="utf-8",
    )
    result = ScanRunner().scan(tmp_path, include_chains=False)
    suppressed = {(f.rule_id, f.resource_address) for f in result.suppressed_findings}
    active = {(f.rule_id, f.resource_address) for f in result.active_findings}

    assert ("INF-AWS-002", "aws_sagemaker_notebook_instance.sandbox") in suppressed
    assert ("INF-AWS-001", "aws_sagemaker_notebook_instance.no_reason") in active
    assert any("missing required reason" in w for w in result.warnings)


def test_expiring_config_suppression(tmp_path: Path) -> None:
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
    cfg = InferaConfig(
        suppressions=[
            SuppressionEntry(
                rule_id="INF-AZR-002",
                resource="azurerm_cognitive_account.oai",
                reason="Entra ID migration in progress",
                expires=date(2026, 12, 31),
            )
        ]
    )
    runner = ScanRunner()

    active_res = runner.scan(tmp_path, config=cfg, today=date(2026, 12, 1))
    assert any(f.rule_id == "INF-AZR-002" for f in active_res.suppressed_findings)
    assert not any("Expired suppression" in w for w in active_res.warnings)

    expired_res = runner.scan(tmp_path, config=cfg, today=date(2027, 1, 5))
    assert any(f.rule_id == "INF-AZR-002" for f in expired_res.active_findings)
    assert any("Expired suppression" in w for w in expired_res.warnings)


def test_load_malformed_config_raises(tmp_path: Path) -> None:
    bad = tmp_path / ".infera.yml"
    bad.write_text(
        "fail_on: extreme\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(config_path=bad)

    missing_reason = tmp_path / "bad_supp.yml"
    missing_reason.write_text(
        "suppressions:\n  - rule_id: INF-AWS-001\n    path: main.tf\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(config_path=missing_reason)
