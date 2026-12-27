"""Tests for Kubernetes LLM and Vector Database rules (INF-K8S-001..003, INF-VDB-001..003)."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import finding_ids, scan_path

K8S_RULES = {"INF-K8S-001", "INF-K8S-002", "INF-K8S-003"}
VDB_RULES = {"INF-VDB-001", "INF-VDB-002", "INF-VDB-003"}


def test_k8s_llm_rules_true_positives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "k8s_vdb_vulnerable.yaml", include_chains=False)
    ids = finding_ids(result)
    assert K8S_RULES.issubset(ids), f"Missing K8S rules: {K8S_RULES - ids}"


def test_k8s_llm_rules_true_negatives(fixtures_dir: Path) -> None:
    result = scan_path(fixtures_dir / "k8s_secure.yaml", include_chains=False)
    ids = finding_ids(result)
    assert not (K8S_RULES & ids), f"Unexpected K8S false positives: {K8S_RULES & ids}"


def test_vector_db_rules_true_positives(fixtures_dir: Path) -> None:
    dc_ids = finding_ids(scan_path(fixtures_dir / "docker_compose_vulnerable.yml", include_chains=False))
    aws_ids = finding_ids(scan_path(fixtures_dir / "aws_vulnerable.tf", include_chains=False))
    assert {"INF-VDB-001", "INF-VDB-003", "INF-K8S-001", "INF-K8S-003"}.issubset(dc_ids)
    assert "INF-VDB-002" in aws_ids


def test_vector_db_rules_true_negatives(fixtures_dir: Path) -> None:
    dc_ids = finding_ids(scan_path(fixtures_dir / "docker_compose_secure.yml", include_chains=False))
    aws_ids = finding_ids(scan_path(fixtures_dir / "aws_secure.tf", include_chains=False))
    assert not ({"INF-VDB-001", "INF-VDB-003", "INF-K8S-001", "INF-K8S-003"} & dc_ids)
    assert "INF-VDB-002" not in aws_ids
    assert not (VDB_RULES & (dc_ids | aws_ids))
