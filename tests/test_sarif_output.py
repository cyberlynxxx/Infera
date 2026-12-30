"""Tests verifying strict SARIF 2.1.0 output structure and 105-rule catalog completeness."""

from __future__ import annotations

import json
from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.reporters.sarif import render_sarif_report
from infera.rules import build_default_registry


def test_all_105_rules_registered() -> None:
    rules = build_default_registry().get_all_metadata()
    rule_ids = {r.rule_id for r in rules}
    expected = (
        {f"INF-AWS-{i:03d}" for i in range(1, 14)}
        | {f"INF-GCP-{i:03d}" for i in range(1, 8)}
        | {f"INF-AZR-{i:03d}" for i in range(1, 9)}
        | {f"INF-K8S-{i:03d}" for i in range(1, 4)}
        | {f"INF-VDB-{i:03d}" for i in range(1, 4)}
        | {f"INF-MLO-{i:03d}" for i in range(1, 5)}
        | {f"INF-CICD-{i:03d}" for i in range(1, 5)}
        | {f"INF-AGT-{i:03d}" for i in range(1, 6)}
        | {f"INF-STF-{i:03d}" for i in range(1, 4)}
        | {f"INF-DCK-{i:03d}" for i in range(1, 6)}
        | {f"INF-APP-{i:03d}" for i in range(1, 7)}
        | {f"INF-IAM-{i:03d}" for i in range(1, 6)}
        | {f"INF-FIN-{i:03d}" for i in range(1, 5)}
        | {f"INF-TS-{i:03d}" for i in range(1, 6)}
        | {f"INF-NET-{i:03d}" for i in range(1, 6)}
        | {f"INF-SUP-{i:03d}" for i in range(1, 6)}
        | {f"INF-PRM-{i:03d}" for i in range(1, 5)}
        | {f"INF-SEC-{i:03d}" for i in range(1, 4)}
        | {f"INF-DAT-{i:03d}" for i in range(1, 4)}
        | {f"INF-KST-{i:03d}" for i in range(1, 4)}
        | {f"INF-XFL-{i:03d}" for i in range(1, 3)}
        | {f"INF-CHN-{i:03d}" for i in range(1, 31)}
    )
    assert rule_ids == expected
    assert len(rules) == 130


def test_sarif_2_1_0_schema_and_metadata(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    raw = render_sarif_report(result)
    sarif = json.loads(raw)

    assert sarif["version"] == "2.1.0"
    assert "sarif-schema-2.1.0.json" in sarif["$schema"]
    assert len(sarif["runs"]) == 1

    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Infera"
    assert len(driver["rules"]) == 130

    for rule in driver["rules"]:
        assert "shortDescription" in rule
        assert "fullDescription" in rule
        assert "help" in rule
        props = rule["properties"]
        assert "tags" in props
        assert any(tag.startswith("LLM") for tag in props["tags"])
        assert any(tag.startswith("AML.") for tag in props["tags"])
        float(props["security-severity"])

    results = sarif["runs"][0]["results"]
    assert len(results) > 0
    for item in results:
        assert item["ruleId"].startswith("INF-")
        loc = item["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        assert "\\" not in uri
        assert loc["region"]["startLine"] >= 1
        assert "inferaFindingHash" in item["partialFingerprints"]
