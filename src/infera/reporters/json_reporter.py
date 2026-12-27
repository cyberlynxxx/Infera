"""Machine-readable JSON reporter for SIEM and CI/CD pipelines."""

from __future__ import annotations

import json
from typing import Any

from infera import __version__
from infera.engine.runner import ScanResult
from infera.models.finding import Severity


def render_json_report(result: ScanResult) -> str:
    """Serialize a ScanResult into deterministic machine-readable JSON."""
    active = result.active_findings
    counts = {
        sev.value: sum(1 for f in active if f.severity is sev)
        for sev in Severity
    }
    payload: dict[str, Any] = {
        "tool": {"name": "infera", "version": __version__},
        "summary": {
            "target_path": result.target_path,
            "scanned_files": result.scanned_files,
            "resource_count": result.resource_count,
            "edge_count": result.edge_count,
            "rule_count": result.rule_count,
            "elapsed_ms": result.elapsed_ms,
            "active_findings": len(active),
            "suppressed_findings": len(result.suppressed_findings),
            "baselined_findings": len(result.baselined_findings),
            "attack_chains": len(result.attack_chain_findings),
            "blast_radius_score": result.blast_radius.score,
            "blast_radius_grade": result.blast_radius.grade,
            "severity_counts": counts,
        },
        "blast_radius": result.blast_radius.model_dump(mode="json"),
        "git_diff": result.git_diff.model_dump(mode="json") if result.git_diff else None,
        "warnings": result.warnings,
        "parse_errors": result.parse_errors,
        "findings": [f.model_dump(mode="json") for f in active],
        "suppressed": [f.model_dump(mode="json") for f in result.suppressed_findings],
        "baselined": [f.model_dump(mode="json") for f in result.baselined_findings],
        "attack_chains": [f.model_dump(mode="json") for f in result.attack_chain_findings],
        "narratives": [n.model_dump(mode="json") for n in result.narratives],
    }
    return json.dumps(payload, indent=2)
