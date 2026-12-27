"""Tests for Azure OpenAI & AI Services rules (INF-AZR-001 .. INF-AZR-005)."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import finding_ids, scan_path

ALL_AZR_RULES = {f"INF-AZR-{i:03d}" for i in range(1, 6)}


def test_azure_ai_rules_true_positives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "azure_vulnerable.tf", include_chains=False)
    ids = finding_ids(result)
    assert ALL_AZR_RULES.issubset(ids), f"Missing Azure rules: {ALL_AZR_RULES - ids}"


def test_azure_ai_rules_true_negatives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "azure_secure.tf", include_chains=False)
    ids = finding_ids(result)
    assert not (ALL_AZR_RULES & ids), f"Unexpected Azure false positives: {ALL_AZR_RULES & ids}"
