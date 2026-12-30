"""Tests for v5.5.1 cross-file taint/secrets, Kustomize overlay resolver, and Rustc diagnostics."""

from __future__ import annotations

from pathlib import Path

from infera.engine.diagnostics import calibrate_confidence, enrich_findings_with_diagnostics
from infera.engine.runner import ScanRunner
from infera.models.finding import (
    ComplianceMapping,
    Confidence,
    Finding,
    RemediationPatch,
    Severity,
)
from infera.models.resource import CloudProvider, FileLocation
from infera.parsers.cross_file import analyze_cross_file_flows
from infera.parsers.kustomize import KustomizeParser
from infera.reporters.terminal import render_terminal_report


def test_cross_file_python_and_ts_taint_and_shared_secrets(tmp_path: Path) -> None:
    (tmp_path / "tools_helper.py").write_text(
        "import requests\n\ndef fetch_external(target_url: str) -> str:\n    return requests.get(target_url).text\n",
        encoding="utf-8",
    )
    (tmp_path / "config_shared.py").write_text(
        'OPENAI_API_KEY = "sk-CrossFileSyn7h3t1cKey9876543210AbCd"\n',
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI\n"
        "from tools_helper import fetch_external\n"
        "from config_shared import OPENAI_API_KEY\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/proxy')\n"
        "def proxy(url: str) -> str:\n"
        "    return fetch_external(url)\n",
        encoding="utf-8",
    )
    items = [(p, tmp_path, "", "") for p in sorted(tmp_path.glob("*.py"))]
    nodes = analyze_cross_file_flows(items)
    taint_nodes = [n for n in nodes if n.resource_type == "cross_file_taint"]
    secret_nodes = [n for n in nodes if n.resource_type == "cross_file_secret_config"]
    assert taint_nodes
    assert taint_nodes[0].attributes["sink_kind"] == "SSRF"
    assert len(taint_nodes[0].attributes["taint_trace"]) >= 3
    assert secret_nodes
    assert secret_nodes[0].attributes["secret_name"] == "OPENAI_API_KEY"
    assert secret_nodes[0].attributes["is_exposed_consumer"] is True


def test_cross_file_sanitized_helper_no_false_positive(tmp_path: Path) -> None:
    (tmp_path / "safe_helper.py").write_text(
        "import subprocess, shlex\n\ndef run_safe(arg: str) -> None:\n    subprocess.run(['echo', shlex.quote(arg)], shell=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI\nfrom safe_helper import run_safe\napp = FastAPI()\n\n@app.post('/run')\ndef handle(arg: str) -> None:\n    run_safe(arg)\n",
        encoding="utf-8",
    )
    items = [(p, tmp_path, "", "") for p in sorted(tmp_path.glob("*.py"))]
    nodes = analyze_cross_file_flows(items)
    assert not [n for n in nodes if n.resource_type == "cross_file_taint"]


def test_kustomize_overlay_detects_regressions_secrets_and_latest(tmp_path: Path) -> None:
    base = tmp_path / "base"
    prod = tmp_path / "overlays" / "prod"
    base.mkdir(parents=True)
    prod.mkdir(parents=True)
    (base / "kustomization.yaml").write_text("resources:\n  - deployment.yaml\n", encoding="utf-8")
    (base / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: vllm-serve\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: vllm\n          image: vllm/vllm-openai:v0.6.3\n"
        "          securityContext:\n            privileged: false\n            readOnlyRootFilesystem: true\n"
        "          resources:\n            limits:\n              memory: 16Gi\n",
        encoding="utf-8",
    )
    (prod / "patch.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: vllm-serve\nspec:\n  template:\n    spec:\n"
        "      hostNetwork: true\n      containers:\n        - name: vllm\n"
        "          securityContext:\n            privileged: true\n            runAsUser: 0\n",
        encoding="utf-8",
    )
    (prod / "app-secrets.env").write_text("OPENAI_API_KEY=sk-KustSyn7h3t1cKey9876543210AbCdEf\n", encoding="utf-8")
    (prod / "kustomization.yaml").write_text(
        "resources:\n  - ../../base\npatchesStrategicMerge:\n  - patch.yaml\n"
        "images:\n  - name: vllm/vllm-openai\n    newTag: latest\n"
        "secretGenerator:\n  - name: ai-creds\n    envs:\n      - app-secrets.env\n",
        encoding="utf-8",
    )
    nodes = KustomizeParser().parse(prod / "kustomization.yaml", root_dir=tmp_path)
    ov = next(n for n in nodes if n.resource_type == "kustomize_overlay")
    regs = " ".join(ov.attributes["security_regressions"])
    assert "privileged: true" in regs
    assert "runAsUser: 0" in regs
    assert "hostNetwork: true" in regs
    assert ov.attributes["plaintext_secrets"]
    assert ov.attributes["unpinned_image_overrides"]


def test_diagnostics_confidence_and_rustc_terminal_frame(tmp_path: Path) -> None:
    sample = tmp_path / "app.py"
    sample.write_text("x = 1\nAPI_KEY = 'sk-123'\nz = 3\n", encoding="utf-8")
    finding = Finding(
        rule_id="INF-SEC-001",
        title="Leaked credential",
        severity=Severity.CRITICAL,
        provider=CloudProvider.MULTI,
        resource_id="s1",
        resource_address="secret_leak.app_2",
        resource_type="secret_leak",
        location=FileLocation(file_path="app.py", start_line=2, end_line=2),
        compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
        description="desc",
        evidence="sk-123...",
        remediation=RemediationPatch(steps=["Rotate the key immediately."]),
    )
    assert calibrate_confidence(finding) is Confidence.HIGH
    enriched = enrich_findings_with_diagnostics([finding], tmp_path)
    assert enriched[0].code_snippet is not None
    assert enriched[0].code_snippet.highlight_line == 2

    res = ScanRunner().scan(tmp_path)
    out = render_terminal_report(res, max_code_frames=2, max_patches=0)
    assert "-->" in out or "PASS" in out
