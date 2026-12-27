"""Tests for GCP Vertex AI rules (INF-GCP-001 .. INF-GCP-005)."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import finding_ids, scan_path

ALL_GCP_RULES = {f"INF-GCP-{i:03d}" for i in range(1, 6)}


def test_gcp_ai_rules_true_positives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "gcp_vulnerable.tf", include_chains=False)
    ids = finding_ids(result)
    assert ALL_GCP_RULES.issubset(ids), f"Missing GCP rules: {ALL_GCP_RULES - ids}"


def test_gcp_ai_rules_true_negatives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "gcp_secure.tf", include_chains=False)
    ids = finding_ids(result)
    assert not (ALL_GCP_RULES & ids), f"Unexpected GCP false positives: {ALL_GCP_RULES & ids}"
