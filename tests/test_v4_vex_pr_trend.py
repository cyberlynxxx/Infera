"""Tests for CycloneDX 1.6 VEX, PR comment reporter, scan diffing, and git risk trend."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from infera.bom import generate_cyclonedx_vex
from infera.engine.runner import ScanRunner
from infera.engine.trend import (
    compare_scans,
    compute_git_trend,
    render_scan_diff_terminal,
    render_trend_terminal,
)
from infera.reporters import render_json_report, render_pr_comment, render_scan_diff_pr_comment


def test_cyclonedx_1_6_vex_export(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    vex = generate_cyclonedx_vex(result, include_bom_components=True)

    assert vex["bomFormat"] == "CycloneDX"
    assert vex["specVersion"] == "1.6"
    assert len(vex["vulnerabilities"]) > 0
    assert len(vex["components"]) > 0

    states = {v["analysis"]["state"] for v in vex["vulnerabilities"]}
    assert "exploitable" in states


def test_pr_comment_and_diff_scans(fixtures_dir: Path, tmp_path: Path) -> None:
    old_res = ScanRunner().scan(fixtures_dir / "aws_secure.tf")
    new_res = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")

    old_file = tmp_path / "old.json"
    new_file = tmp_path / "new.json"
    old_file.write_text(render_json_report(old_res), encoding="utf-8")
    new_file.write_text(render_json_report(new_res), encoding="utf-8")

    diff = compare_scans(old_file, new_file)
    assert diff.score_delta > 0
    assert len(diff.new_findings) > 0
    assert len(diff.new_chains) > 0
    assert "Infera Scan Comparison" in render_scan_diff_terminal(diff)
    assert "Infera Scan Delta" in render_scan_diff_pr_comment(diff)

    pr_md = render_pr_comment(new_res, diff_summary=diff)
    assert "## Infera Security Review" in pr_md
    assert "Fix First (Top Chokepoint)" in pr_md
    assert "<details>" in pr_md


def test_git_trend_handles_repo_and_non_git(tmp_path: Path) -> None:
    non_git = tmp_path / "plain"
    non_git.mkdir()
    (non_git / "app.tf").write_text(
        'resource "aws_sagemaker_notebook_instance" "nb" {\n  name = "nb"\n  role_arn = "r"\n}\n',
        encoding="utf-8",
    )
    pts = compute_git_trend(non_git, commits=2)
    assert len(pts) == 1
    assert pts[0].commit == "working-tree"
    assert "Blast Radius Risk Trend" in render_trend_terminal(pts)

    # Real mini git repo with 1 commit
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.tf").write_text(
        'resource "aws_sagemaker_notebook_instance" "nb" {\n  name = "nb"\n  role_arn = "r"\n}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    git_pts = compute_git_trend(repo, commits=3)
    assert len(git_pts) == 1
    assert git_pts[0].subject == "init"
    assert json.loads(json.dumps(git_pts[0].model_dump()))["active_findings"] > 0
