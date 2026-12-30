"""Tests for policy gate + attestation, watch mode, autofix v2 git patch, and doctor."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from typer.testing import CliRunner

from infera.cli import app
from infera.engine.autofix import run_autofix
from infera.engine.gate import (
    PolicyGateConfig,
    build_attestation_document,
    evaluate_policy_gate,
    write_attestation,
)
from infera.engine.runner import ScanRunner
from infera.engine.watch import run_watch_loop
from infera.models.finding import Severity


def test_policy_gate_and_tamper_evident_attestation(fixtures_dir: Path, tmp_path: Path) -> None:
    vuln_res = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    cfg = PolicyGateConfig(
        max_blast_radius=50,
        fail_on_severity=Severity.HIGH,
        fail_on_chains=True,
        block_escalation=False,
    )
    gr = evaluate_policy_gate(vuln_res, cfg)
    assert not gr.passed
    att = build_attestation_document(vuln_res, gr, cfg)
    assert att["_type"] == "https://in-toto.io/Statement/v1"
    assert att["predicate"]["verdict"] == "FAIL"
    canonical = json.dumps(att["predicate"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert att["integrity"]["payload_digest"] == hashlib.sha256(canonical).hexdigest()

    out_att = tmp_path / "att.json"
    write_attestation(att, out_att)
    assert json.loads(out_att.read_text(encoding="utf-8"))["subject"]

    sec_res = ScanRunner().scan(fixtures_dir / "aws_secure.tf")
    sec_gr = evaluate_policy_gate(sec_res, PolicyGateConfig(max_blast_radius=50, fail_on_severity=Severity.HIGH, fail_on_chains=True))
    assert sec_gr.passed


def test_watch_loop_detects_live_change(tmp_path: Path) -> None:
    tf = tmp_path / "nb.tf"
    tf.write_text('resource "aws_sagemaker_notebook_instance" "n" {\n  name = "w"\n  direct_internet_access = "Enabled"\n}\n', encoding="utf-8")
    ticks = 0

    def fake_sleep(_sec: float) -> None:
        nonlocal ticks
        ticks += 1
        if ticks == 1:
            tf.write_text(
                'resource "aws_sagemaker_notebook_instance" "n" {\n  name = "w"\n  direct_internet_access = "Disabled"\n  root_access = "Disabled"\n}\n',
                encoding="utf-8",
            )

    summaries = run_watch_loop([tmp_path], interval=0.05, max_cycles=1, sleep_fn=fake_sleep)
    assert len(summaries) == 1
    assert summaries[0].resolved_finding_ids
    assert summaries[0].after_score <= summaries[0].before_score


def test_autofix_v2_python_dockerfile_and_git_patch(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'import torch\nimport requests\nw = torch.load("m.pt")\nrequests.get("https://api.openai.com/v1/models", verify=False)\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        'FROM pytorch/pytorch:2.5.1\nCMD ["python", "app.py"]\n',
        encoding="utf-8",
    )
    dry = run_autofix(tmp_path, apply=False)
    assert "diff --git a/app.py b/app.py" in dry.git_patch
    assert "diff --git a/Dockerfile b/Dockerfile" in dry.git_patch
    assert "weights_only=True" in dry.git_patch
    assert "verify=True" in dry.git_patch
    assert "USER 10001" in dry.git_patch

    applied = run_autofix(tmp_path, apply=True)
    assert applied.files_modified
    assert not applied.files_rolled_back
    assert "weights_only=True" in (tmp_path / "app.py").read_text(encoding="utf-8")
    assert "USER 10001" in (tmp_path / "Dockerfile").read_text(encoding="utf-8")


def test_infera_doctor_cli() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["doctor"])
    assert res.exit_code == 0
    assert "120" in res.output
    assert "95" in res.output
    assert "25" in res.output
    assert "PromptAuditParser" in res.output
