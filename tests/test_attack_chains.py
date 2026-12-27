"""Tests for cross-resource multi-hop AI attack chains (INF-CHN-001 .. INF-CHN-004)."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import finding_ids, scan_path


def test_aws_attack_chains_true_positives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "aws_vulnerable.tf", include_chains=True)
    ids = finding_ids(result)
    assert {"INF-CHN-001", "INF-CHN-002", "INF-CHN-003"}.issubset(ids)


def test_gcp_attack_chain_001_true_positive(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "gcp_vulnerable.tf", include_chains=True)
    assert "INF-CHN-001" in finding_ids(result)


def test_compose_and_k8s_attack_chains_true_positives(fixtures_dir: Path) -> None:
    dc_ids = finding_ids(scan_path(fixtures_dir / "docker_compose_vulnerable.yml", include_chains=True))
    k8s_ids = finding_ids(scan_path(fixtures_dir / "k8s_vdb_vulnerable.yaml", include_chains=True))
    assert {"INF-CHN-003", "INF-CHN-004"}.issubset(dc_ids)
    assert "INF-CHN-004" in k8s_ids


def test_attack_chains_true_negatives(fixtures_dir: Path) -> None:
    for name in ("aws_secure.tf", "gcp_secure.tf", "azure_secure.tf", "k8s_secure.yaml", "docker_compose_secure.yml"):
        result = scan_path(fixtures_dir / name, include_chains=True)
        chain_ids = {f.rule_id for f in result.attack_chain_findings}
        assert not chain_ids, f"Unexpected attack chains in {name}: {chain_ids}"
