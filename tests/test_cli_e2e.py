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
    assert "4.0.0" in ver.output
    assert "105 rules loaded" in ver.output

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


def test_cli_ci_smoke_sarif_counts_and_posix_paths(tmp_path: Path) -> None:
    examples_dir = Path(__file__).resolve().parent.parent / "examples"
    custom_rules_dir = examples_dir / "custom_rules"

    builtin_sarif = tmp_path / "builtin.sarif"
    custom_sarif = tmp_path / "custom.sarif"

    builtin_res = runner.invoke(
        app,
        ["scan", str(examples_dir), "--format", "sarif", "--output", str(builtin_sarif)],
    )
    assert builtin_res.exit_code == 1
    builtin_data = json.loads(builtin_sarif.read_text(encoding="utf-8"))
    assert builtin_data["version"] == "2.1.0"
    assert len(builtin_data["runs"][0]["tool"]["driver"]["rules"]) == 105
    assert len(builtin_data["runs"][0]["results"]) > 0

    custom_res = runner.invoke(
        app,
        [
            "scan",
            str(examples_dir),
            "--rules-dir",
            str(custom_rules_dir),
            "--format",
            "sarif",
            "--output",
            str(custom_sarif),
        ],
    )
    assert custom_res.exit_code == 1
    custom_data = json.loads(custom_sarif.read_text(encoding="utf-8"))
    assert custom_data["version"] == "2.1.0"
    assert len(custom_data["runs"][0]["tool"]["driver"]["rules"]) == 108
    assert len(custom_data["runs"][0]["results"]) > 0

    # Ensure POSIX separators in SARIF URIs across Windows and Linux.
    for sarif_payload in (builtin_data, custom_data):
        for res in sarif_payload["runs"][0]["results"]:
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            assert "\\" not in uri

    # Ensure POSIX separators in JSON findings and fingerprints.
    json_res = runner.invoke(app, ["scan", str(examples_dir), "--format", "json"])
    assert json_res.exit_code == 1
    json_data = json.loads(json_res.output)
    for finding in json_data["findings"]:
        assert "\\" not in finding["location"]["file_path"]
        assert finding["fingerprint"]

    # Baseline create + scan with baseline exits 0 on unchanged codebase.
    baseline_path = tmp_path / "baseline.json"
    b_create = runner.invoke(
        app,
        ["baseline", "create", str(examples_dir), "--output", str(baseline_path)],
    )
    assert b_create.exit_code == 0
    assert baseline_path.exists()

    b_scan = runner.invoke(
        app,
        ["scan", str(examples_dir), "--baseline", str(baseline_path)],
    )
    assert b_scan.exit_code == 0

    # Compliance and dry-run auto-fix exit 0.
    comp_res = runner.invoke(
        app,
        ["compliance", str(examples_dir), "--framework", "all", "--format", "terminal"],
    )
    assert comp_res.exit_code == 0

    fix_res = runner.invoke(
        app,
        ["fix", str(examples_dir / "vulnerable_aws_rag"), "--dry-run"],
    )
    assert fix_res.exit_code == 0
