"""CycloneDX 1.6 VEX (Vulnerability Exploitability eXchange) exporter."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from infera import __version__
from infera.bom.cyclonedx import generate_ai_bom
from infera.graph.network_reachability import namespace_has_default_deny_ingress
from infera.models.finding import Finding, Severity
from infera.models.graph import NodeRole

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult

_VEX_NS = uuid.UUID("c4b7f8d2-9013-4b5e-9f22-1d6b8e3044f7")


def _vex_severity(sev: Severity) -> str:
    return sev.value


def classify_vex_state(
    finding: Finding,
    result: ScanResult,
) -> tuple[str, str, str]:
    """Classify a Finding into (state, justification, detail) per CycloneDX 1.6 VEX."""
    if finding.suppressed or finding.baselined:
        reason = finding.suppression_reason or "baselined legacy finding"
        return ("not_affected", "code_not_reachable", f"Suppressed/baselined: {reason}")

    # Protected at perimeter if K8s workload is in a namespace with default-deny ingress
    if finding.resource_type in {"k8s_deployment", "k8s_statefulset", "k8s_pod"}:
        node = result.graph.nodes.get(finding.resource_id)
        if node is not None and not finding.rule_id.startswith("INF-NET-003"):
            ns = str(node.metadata.get("namespace", "default"))
            if namespace_has_default_deny_ingress(ns, result.graph) and finding.rule_id not in {
                "INF-K8S-002",
                "INF-K8S-003",
                "INF-MLO-002",
            }:
                return (
                    "not_affected",
                    "protected_at_perimeter",
                    f"Mitigated by default-deny ingress NetworkPolicy in namespace '{ns}'",
                )

    chain_addrs = {
        addr for ch in result.attack_chain_findings for addr in ch.chain_nodes
    }
    if finding.rule_id.startswith("INF-CHN-") or finding.resource_address in chain_addrs:
        return (
            "exploitable",
            "",
            "Reachable on an active multi-hop attack chain",
        )

    role = result.blast_radius.node_roles.get(finding.resource_id)
    if role is NodeRole.ENTRY_POINT:
        return (
            "exploitable",
            "",
            "Directly reachable on an internet-facing or entry-point resource",
        )

    return (
        "in_triage",
        "",
        "Isolated finding not currently part of a multi-hop attack chain",
    )


def generate_cyclonedx_vex(
    result: ScanResult,
    *,
    include_bom_components: bool = False,
    target_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Generate a valid CycloneDX 1.6 VEX document from a ScanResult."""
    base_bom = generate_ai_bom(result, target_paths=target_paths) if include_bom_components else None

    vulnerabilities: list[dict[str, Any]] = []
    for f in result.findings:
        state, justification, detail = classify_vex_state(f, result)
        analysis: dict[str, str] = {"state": state, "detail": detail}
        if justification:
            analysis["justification"] = justification

        vuln_id = f"{f.rule_id}-{f.fingerprint[:8]}" if f.fingerprint else f.rule_id
        vuln: dict[str, Any] = {
            "id": vuln_id,
            "source": {"name": "infera", "url": "https://github.com/cyberlynxxx/infera"},
            "ratings": [
                {
                    "source": {"name": "infera"},
                    "severity": _vex_severity(f.severity),
                    "score": float(f.severity.security_severity),
                    "method": "other",
                }
            ],
            "description": f"{f.title} — {f.evidence}",
            "analysis": analysis,
            "affects": [{"ref": f"infera:resource:{f.resource_address}"}],
            "properties": [
                {"name": "infera:rule_id", "value": f.rule_id},
                {"name": "infera:location", "value": f"{f.location.file_path}:{f.location.start_line}"},
            ],
        }
        vulnerabilities.append(vuln)

    serial_uuid = uuid.uuid5(_VEX_NS, f"{result.target_path}:{len(vulnerabilities)}:{result.resource_count}")
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "infera", "version": __version__}
                ]
            },
            "component": {
                "type": "application",
                "name": result.target_path,
                "bom-ref": f"infera:target:{result.target_path}",
            },
        },
        "vulnerabilities": vulnerabilities,
    }
    if base_bom is not None:
        doc["components"] = base_bom.get("components", [])
        doc["dependencies"] = base_bom.get("dependencies", [])
    return doc
