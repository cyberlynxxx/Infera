"""True Positive + True Negative tests for all 10 new v5.5.1 rules and 5-framework mappings."""

from __future__ import annotations

from pathlib import Path

from infera.compliance.frameworks import get_rule_frameworks
from infera.engine.runner import ScanRunner
from infera.rules import build_default_registry


def test_v55_rules_all_have_5_framework_mappings() -> None:
    reg = build_default_registry()
    all_meta = {m.rule_id: m for m in reg.get_all_metadata()}
    assert len(all_meta) == 130
    new_ids = (
        "INF-KST-001", "INF-KST-002", "INF-KST-003",
        "INF-XFL-001", "INF-XFL-002",
        "INF-CHN-026", "INF-CHN-027", "INF-CHN-028", "INF-CHN-029", "INF-CHN-030",
    )
    for rid in new_ids:
        meta = all_meta[rid]
        assert meta.compliance.owasp_llm
        assert meta.compliance.mitre_atlas
        extra = get_rule_frameworks(rid)
        assert extra["nist"] and extra["eu_ai_act"] and extra["iso42001"]


def test_kustomize_rules_and_chains_027_028_030_tp_tn(tmp_path: Path) -> None:
    # True Positive
    tp = tmp_path / "tp"
    base = tp / "base"
    prod = tp / "overlays" / "prod"
    base.mkdir(parents=True)
    prod.mkdir(parents=True)
    (base / "kustomization.yaml").write_text("resources:\n  - dep.yaml\n", encoding="utf-8")
    (base / "dep.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: vllm\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: vllm\n          image: vllm/vllm-openai:v0.6.3\n"
        "          securityContext:\n            privileged: false\n            readOnlyRootFilesystem: true\n"
        "          resources:\n            limits:\n              memory: 16Gi\n",
        encoding="utf-8",
    )
    (prod / "patch.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: vllm\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: vllm\n          securityContext:\n            privileged: true\n",
        encoding="utf-8",
    )
    (prod / "kustomization.yaml").write_text(
        "resources:\n  - ../../base\npatchesStrategicMerge:\n  - patch.yaml\n"
        "images:\n  - name: vllm/vllm-openai\n    newTag: latest\n"
        "secretGenerator:\n  - name: ai-sec\n    literals:\n      - OPENAI_API_KEY=sk-KstRuleTestKey9876543210AbCd\n",
        encoding="utf-8",
    )
    tp_rules = {f.rule_id for f in ScanRunner().scan(tp).active_findings}
    assert {"INF-KST-001", "INF-KST-002", "INF-KST-003", "INF-CHN-027", "INF-CHN-028", "INF-CHN-030"} <= tp_rules

    # True Negative
    tn = tmp_path / "tn"
    b2 = tn / "base"
    p2 = tn / "overlays" / "prod"
    b2.mkdir(parents=True)
    p2.mkdir(parents=True)
    (b2 / "kustomization.yaml").write_text("resources:\n  - dep.yaml\n", encoding="utf-8")
    (b2 / "dep.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: vllm\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: vllm\n          image: vllm/vllm-openai:v0.6.3\n"
        "          securityContext:\n            privileged: false\n            readOnlyRootFilesystem: true\n"
        "          resources:\n            limits:\n              memory: 16Gi\n",
        encoding="utf-8",
    )
    (p2 / "kustomization.yaml").write_text(
        "resources:\n  - ../../base\nimages:\n  - name: vllm/vllm-openai\n    newTag: v0.6.4\n",
        encoding="utf-8",
    )
    tn_rules = {f.rule_id for f in ScanRunner().scan(tn).active_findings}
    assert not ({"INF-KST-001", "INF-KST-002", "INF-KST-003", "INF-CHN-027", "INF-CHN-028", "INF-CHN-030"} & tn_rules)


def test_crossfile_rules_and_chains_026_029_tp_tn(tmp_path: Path) -> None:
    tp = tmp_path / "tp"
    tp.mkdir()
    (tp / "helper.py").write_text(
        "import requests\ndef fetch(url: str) -> str:\n    return requests.get(url).text\n",
        encoding="utf-8",
    )
    (tp / "shared_cfg.py").write_text(
        'OPENAI_API_KEY = "sk-CrossFileChainKey9876543210AbCd"\n',
        encoding="utf-8",
    )
    (tp / "api.py").write_text(
        "from fastapi import FastAPI\nfrom helper import fetch\nfrom shared_cfg import OPENAI_API_KEY\n"
        "app = FastAPI()\n@app.get('/x')\ndef go(url: str) -> str:\n    return fetch(url)\n",
        encoding="utf-8",
    )
    (tp / "imds.tf").write_text(
        'resource "aws_instance" "web" {\n  ami = "ami-12345678"\n  instance_type = "t3.medium"\n}\n',
        encoding="utf-8",
    )
    tp_res = ScanRunner().scan(tp)
    tp_rules = {f.rule_id for f in tp_res.active_findings}
    assert {"INF-XFL-001", "INF-XFL-002", "INF-CHN-026", "INF-CHN-029"} <= tp_rules
    xfl = next(f for f in tp_res.active_findings if f.rule_id == "INF-XFL-001")
    assert len(xfl.taint_trace) >= 3

    tn = tmp_path / "tn"
    tn.mkdir()
    (tn / "helper.py").write_text(
        "import subprocess, shlex\ndef safe(x: str) -> None:\n    subprocess.run(['echo', shlex.quote(x)])\n",
        encoding="utf-8",
    )
    (tn / "shared_cfg.py").write_text(
        "import os\nOPENAI_API_KEY = os.environ['OPENAI_API_KEY']\n",
        encoding="utf-8",
    )
    (tn / "api.py").write_text(
        "from fastapi import FastAPI\nfrom helper import safe\nfrom shared_cfg import OPENAI_API_KEY\n"
        "app = FastAPI()\n@app.get('/x')\ndef go(x: str) -> None:\n    safe(x)\n",
        encoding="utf-8",
    )
    tn_rules = {f.rule_id for f in ScanRunner().scan(tn).active_findings}
    assert not ({"INF-XFL-001", "INF-XFL-002", "INF-CHN-026", "INF-CHN-029"} & tn_rules)
