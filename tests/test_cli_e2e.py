"""End-to-end CLI tests covering commands, formats, and deterministic exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from infera.cli import app

runner = CliRunner()


def test_cli_version_and_rules() -> None:
    ver = runner.invoke(app, ["version"])
    assert ver.exit_code == 0
    assert "2.0.0" in ver.output
    assert "60 rules loaded" in ver.output

    rules_res = runner.invoke(app, ["rules"])
    assert rules_res.exit_code == 0
    assert "INF-AWS-001" in rules_res.output
    assert "INF-AGT-001" in rules_res.output
    assert "INF-STF-001" in rules_res.output
    assert "INF-CHN-010" in rules_res.output


def test_cli_scan_exit_codes_and_formats(fixtures_dir: Path, tmp_path: Path) -> None:
    vuln = runner.invoke(
        app,
        ["scan", str(fixtures_dir / "aws_vulnerable.tf"), "--format", "json"],
    )
    assert vuln.exit_code == 1
    payload = json.loads(vuln.output)
    assert payload["summary"]["active_findings"] > 0
    assert payload["summary"]["attack_chains"] >= 3

    md_res = runner.invoke(
        app,
        ["scan", str(fixtures_dir / "azure_vulnerable.tf"), "--format", "markdown"],
    )
    assert md_res.exit_code == 1
    assert "INF-AZR-001" in md_res.output

    secure = runner.invoke(
        app,
        ["scan", str(fixtures_dir / "aws_secure.tf"), "--format", "terminal"],
    )
    assert secure.exit_code == 0

    sarif_out = tmp_path / "out.sarif"
    sarif_res = runner.invoke(
        app,
        [
            "scan",
            str(fixtures_dir / "gcp_vulnerable.tf"),
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
        ],
    )
    assert sarif_res.exit_code == 1
    assert sarif_out.exists()
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_cli_fail_on_none_and_invalid_path(fixtures_dir: Path, tmp_path: Path) -> None:
    no_fail = runner.invoke(
        app,
        ["scan", str(fixtures_dir / "aws_vulnerable.tf"), "--fail-on", "none"],
    )
    assert no_fail.exit_code == 0

    missing = runner.invoke(app, ["scan", str(tmp_path / "does_not_exist")])
    assert missing.exit_code == 2

    init_path = tmp_path / ".infera.yml"
    init_res = runner.invoke(app, ["init", "--output", str(init_path)])
    assert init_res.exit_code == 0
    assert init_path.exists()
