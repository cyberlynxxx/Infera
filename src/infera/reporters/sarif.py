"""Strict SARIF 2.1.0 report generator compatible with GitHub Code Scanning."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from infera import __version__
from infera.engine.runner import ScanResult
from infera.models.finding import Finding, RuleMetadata
from infera.rules import build_default_registry

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)


def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_id}|{finding.resource_address}|{finding.location.file_path}|{finding.location.start_line}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _rule_to_sarif_descriptor(meta: RuleMetadata) -> dict[str, Any]:
    tags = ["security", "ai-infrastructure", f"provider:{meta.provider.value}"]
    tags.extend(meta.compliance.owasp_llm)
    tags.extend(meta.compliance.mitre_atlas)
    if meta.is_chain_rule:
        tags.append("attack-chain")

    help_text = "\n".join(f"- {step}" for step in meta.remediation.steps)
    if meta.remediation.patch_snippet:
        help_text += f"\n\nRecommended patch:\n```\n{meta.remediation.patch_snippet}\n```"

    return {
        "id": meta.rule_id,
        "name": meta.rule_id,
        "shortDescription": {"text": meta.title},
        "fullDescription": {"text": meta.description},
        "help": {"text": help_text, "markdown": help_text},
        "defaultConfiguration": {"level": meta.severity.sarif_level},
        "properties": {
            "tags": tags,
            "precision": "high",
            "security-severity": meta.severity.security_severity,
            "problem.severity": meta.severity.sarif_level,
        },
    }


def _to_posix_uri(path_str: str) -> str:
    return path_str.replace("\\", "/").lstrip("./")


def build_sarif_dict(
    result: ScanResult,
    rule_catalog: list[RuleMetadata] | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dictionary from a ScanResult."""
    catalog = rule_catalog if rule_catalog is not None else build_default_registry().get_all_metadata()
    rules_sarif = [_rule_to_sarif_descriptor(meta) for meta in catalog]
    rule_index_map = {meta.rule_id: idx for idx, meta in enumerate(catalog)}

    results_sarif: list[dict[str, Any]] = []
    for finding in result.findings:
        uri = _to_posix_uri(finding.location.file_path)
        start_line = max(1, finding.location.start_line)
        end_line = max(start_line, finding.location.end_line)

        item: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level,
            "message": {
                "text": f"{finding.title} ({finding.resource_address}): {finding.evidence}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {
                            "startLine": start_line,
                            "endLine": end_line,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "inferaFindingHash": _fingerprint(finding),
            },
            "properties": {
                "severity": finding.severity.value,
                "provider": finding.provider.value,
                "resourceAddress": finding.resource_address,
                "owaspLlm": finding.compliance.owasp_llm,
                "mitreAtlas": finding.compliance.mitre_atlas,
            },
        }
        if finding.rule_id in rule_index_map:
            item["ruleIndex"] = rule_index_map[finding.rule_id]
        if finding.suppressed:
            item["suppressions"] = [
                {
                    "kind": "inSource",
                    "justification": finding.suppression_reason or "Suppressed",
                }
            ]
        if finding.chain_nodes:
            item["properties"]["attackChain"] = {
                "nodes": finding.chain_nodes,
                "edges": finding.chain_edges,
            }
            item["relatedLocations"] = [
                {
                    "id": idx + 1,
                    "message": {"text": node_addr},
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    },
                }
                for idx, node_addr in enumerate(finding.chain_nodes)
            ]

        results_sarif.append(item)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Infera",
                        "informationUri": "https://github.com/cyberlynxxx/infera",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "rules": rules_sarif,
                    }
                },
                "results": results_sarif,
            }
        ],
    }


def render_sarif_report(
    result: ScanResult,
    rule_catalog: list[RuleMetadata] | None = None,
) -> str:
    """Serialize a ScanResult as indented SARIF 2.1.0 JSON."""
    payload = build_sarif_dict(result, rule_catalog=rule_catalog)
    return json.dumps(payload, indent=2)
