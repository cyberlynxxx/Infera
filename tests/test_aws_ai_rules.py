"""Tests for AWS AI infrastructure rules (INF-AWS-001 .. INF-AWS-010)."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import finding_ids, scan_path

ALL_AWS_RULES = {f"INF-AWS-{i:03d}" for i in range(1, 11)}


def test_aws_ai_rules_true_positives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "aws_vulnerable.tf", include_chains=False)
    ids = finding_ids(result)
    assert ALL_AWS_RULES.issubset(ids), f"Missing AWS rules: {ALL_AWS_RULES - ids}"


def test_aws_ai_rules_true_negatives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "aws_secure.tf", include_chains=False)
    ids = finding_ids(result)
    assert not (ALL_AWS_RULES & ids), f"Unexpected AWS false positives: {ALL_AWS_RULES & ids}"
