"""5-framework AI security & governance compliance mapping for all 120 Infera rules."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from infera.engine.runner import ScanResult
from infera.rules.registry import RuleRegistry

FrameworkKey = Literal["all", "owasp", "atlas", "nist", "eu-ai-act", "iso42001"]

# Authoritative rule -> NIST AI RMF 1.0, EU AI Act, and ISO/IEC 42001 mappings.
# OWASP LLM Top 10 & MITRE ATLAS are read directly from each RuleMetadata.compliance.
_EXTRA_FRAMEWORK_MAP: dict[str, dict[str, list[str]]] = {
    "INF-AWS-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AWS-002": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AWS-003": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AWS-004": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-AWS-005": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.8.4"]},
    "INF-AWS-006": {"nist": ["MAP 3.4", "MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AWS-007": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AWS-008": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-AWS-009": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AWS-010": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AWS-011": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AWS-012": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AWS-013": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-GCP-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-GCP-002": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-GCP-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-GCP-004": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-GCP-005": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-GCP-006": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.8.4"]},
    "INF-GCP-007": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AZR-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AZR-002": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-AZR-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AZR-004": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AZR-005": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-AZR-006": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-AZR-007": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AZR-008": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-K8S-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-K8S-002": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-K8S-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-VDB-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-VDB-002": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-VDB-003": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-MLO-001": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-MLO-002": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-MLO-003": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-MLO-004": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.8.4"]},
    "INF-CICD-001": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CICD-002": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CICD-003": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CICD-004": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.7.3"]},
    "INF-AGT-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AGT-002": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-AGT-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-AGT-004": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-AGT-005": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-STF-001": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-STF-002": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.7.3"]},
    "INF-STF-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.7.3"]},
    "INF-CHN-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-002": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-003": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-CHN-004": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-CHN-005": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-006": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-007": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-008": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-CHN-009": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-010": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-DCK-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-DCK-002": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-DCK-003": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-DCK-004": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-DCK-005": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.8.4"]},
    "INF-APP-001": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-APP-002": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-APP-003": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-APP-004": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-APP-005": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-APP-006": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-IAM-001": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-IAM-002": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-IAM-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-IAM-004": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-IAM-005": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-FIN-001": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.8.4"]},
    "INF-FIN-002": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.8.4"]},
    "INF-FIN-003": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.8.4"]},
    "INF-FIN-004": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.8.4"]},
    "INF-CHN-011": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-012": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-013": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-014": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-CHN-015": {"nist": ["MEASURE 2.6", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.8.4"]},
    "INF-TS-001": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-TS-002": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-TS-003": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-TS-004": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-TS-005": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-NET-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-NET-002": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-NET-003": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-NET-004": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-NET-005": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-SUP-001": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-SUP-002": {"nist": ["MEASURE 2.6", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-SUP-003": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-SUP-004": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 12"], "iso42001": ["A.6.2.6"]},
    "INF-SUP-005": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-016": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-017": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-018": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-019": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-CHN-020": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-PRM-001": {"nist": ["MAP 3.4", "MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-PRM-002": {"nist": ["MEASURE 2.6", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.8.4"]},
    "INF-PRM-003": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-PRM-004": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-SEC-001": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-SEC-002": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-SEC-003": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-DAT-001": {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-DAT-002": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.7.3"]},
    "INF-DAT-003": {"nist": ["MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-021": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-022": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-023": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-024": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-025": {"nist": ["GOVERN 1.2", "MEASURE 2.6"], "eu_ai_act": ["Art. 10", "Art. 15"], "iso42001": ["A.7.3"]},
    "INF-KST-001": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-KST-002": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-KST-003": {"nist": ["MAP 3.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-XFL-001": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-XFL-002": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-CHN-026": {"nist": ["MAP 3.4", "MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.9.3"]},
    "INF-CHN-027": {"nist": ["MANAGE 2.4"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    "INF-CHN-028": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10", "Art. 15"], "iso42001": ["A.7.3"]},
    "INF-CHN-029": {"nist": ["GOVERN 1.2", "MANAGE 2.4"], "eu_ai_act": ["Art. 10"], "iso42001": ["A.7.3"]},
    "INF-CHN-030": {"nist": ["MAP 3.4", "MEASURE 2.6"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
}

FRAMEWORK_LABELS: dict[str, str] = {
    "owasp": "OWASP LLM Top 10 (2025)",
    "atlas": "MITRE ATLAS",
    "nist": "NIST AI RMF 1.0",
    "eu-ai-act": "EU AI Act",
    "iso42001": "ISO/IEC 42001",
}


class ControlResult(BaseModel):
    """Evaluation status of a single framework control."""

    framework: str
    control_id: str
    status: Literal["PASS", "FAIL", "NOT_APPLICABLE"]
    mapped_rules: list[str] = Field(default_factory=list)
    failing_rules: list[str] = Field(default_factory=list)
    failing_locations: list[str] = Field(default_factory=list)


class FrameworkSummary(BaseModel):
    """Aggregated compliance score for a single framework."""

    framework_key: str
    framework_name: str
    total_controls: int
    passed_controls: int
    failed_controls: int
    pass_percentage: float
    controls: list[ControlResult] = Field(default_factory=list)


class ComplianceReport(BaseModel):
    """Aggregated compliance report across one or more frameworks."""

    target_path: str
    frameworks: list[FrameworkSummary] = Field(default_factory=list)


def get_rule_frameworks(rule_id: str) -> dict[str, list[str]]:
    """Return NIST, EU AI Act, and ISO/IEC 42001 control IDs for a rule."""
    return _EXTRA_FRAMEWORK_MAP.get(
        rule_id,
        {"nist": ["GOVERN 1.2"], "eu_ai_act": ["Art. 15"], "iso42001": ["A.6.2.6"]},
    )


def evaluate_compliance(
    result: ScanResult,
    registry: RuleRegistry,
    framework: FrameworkKey = "all",
) -> ComplianceReport:
    """Compute PASS/FAIL compliance status across selected frameworks."""
    selected_keys = (
        ["owasp", "atlas", "nist", "eu-ai-act", "iso42001"]
        if framework == "all"
        else [framework]
    )

    failing_by_rule: dict[str, list[str]] = {}
    for f in result.active_findings:
        failing_by_rule.setdefault(f.rule_id, []).append(
            f"{f.location.file_path}:{f.location.start_line}"
        )

    all_rules = registry.get_all_metadata()
    summaries: list[FrameworkSummary] = []

    for fkey in selected_keys:
        control_to_rules: dict[str, list[str]] = {}
        for meta in all_rules:
            if fkey == "owasp":
                ctrl_ids = meta.compliance.owasp_llm
            elif fkey == "atlas":
                ctrl_ids = meta.compliance.mitre_atlas
            elif fkey == "nist":
                ctrl_ids = get_rule_frameworks(meta.rule_id)["nist"]
            elif fkey == "eu-ai-act":
                ctrl_ids = get_rule_frameworks(meta.rule_id)["eu_ai_act"]
            else:
                ctrl_ids = get_rule_frameworks(meta.rule_id)["iso42001"]

            for cid in ctrl_ids:
                control_to_rules.setdefault(cid, []).append(meta.rule_id)

        controls: list[ControlResult] = []
        passed = 0
        failed = 0
        for cid in sorted(control_to_rules):
            mapped = sorted(set(control_to_rules[cid]))
            failing = sorted(r for r in mapped if r in failing_by_rule)
            locs = sorted({loc for r in failing for loc in failing_by_rule[r]})
            status: Literal["PASS", "FAIL", "NOT_APPLICABLE"] = "FAIL" if failing else "PASS"
            if status == "PASS":
                passed += 1
            else:
                failed += 1
            controls.append(
                ControlResult(
                    framework=FRAMEWORK_LABELS[fkey],
                    control_id=cid,
                    status=status,
                    mapped_rules=mapped,
                    failing_rules=failing,
                    failing_locations=locs,
                )
            )

        total = len(controls)
        pct = round((passed / total) * 100.0, 1) if total > 0 else 100.0
        summaries.append(
            FrameworkSummary(
                framework_key=fkey,
                framework_name=FRAMEWORK_LABELS[fkey],
                total_controls=total,
                passed_controls=passed,
                failed_controls=failed,
                pass_percentage=pct,
                controls=controls,
            )
        )

    return ComplianceReport(target_path=result.target_path, frameworks=summaries)
