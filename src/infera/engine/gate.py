"""CI Policy Gate and tamper-evident in-toto/SLSA-style offline attestation (`infera gate`)."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from infera import __version__
from infera.models.finding import Severity
from infera.models.graph import EdgeType

if TYPE_CHECKING:
    from infera.engine.runner import ScanResult


class PolicyGateConfig(BaseModel):
    """Thresholds evaluated deterministically by `infera gate`."""

    max_blast_radius: int | None = None
    fail_on_severity: Severity | None = Severity.HIGH
    fail_on_chains: bool = False
    block_escalation: bool = False


class PolicyGateCheck(BaseModel):
    """Single policy gate assertion result."""

    name: str
    passed: bool
    actual: str
    threshold: str
    detail: str = ""


class PolicyGateResult(BaseModel):
    """Overall policy gate verdict and checks scorecard."""

    passed: bool
    blast_radius_score: int
    blast_radius_grade: str
    active_findings: int
    attack_chains: int
    escalation_edges: int
    checks: list[PolicyGateCheck] = Field(default_factory=list)


def evaluate_policy_gate(result: ScanResult, config: PolicyGateConfig) -> PolicyGateResult:
    """Evaluate a ScanResult against deterministic PolicyGateConfig thresholds."""
    active = result.active_findings
    chains = result.attack_chain_findings
    esc_count = sum(1 for e in result.graph.edges if e.edge_type is EdgeType.ESCALATES_TO)
    checks: list[PolicyGateCheck] = []

    if config.max_blast_radius is not None:
        ok = result.blast_radius.score <= config.max_blast_radius
        checks.append(
            PolicyGateCheck(
                name="max_blast_radius",
                passed=ok,
                actual=str(result.blast_radius.score),
                threshold=f"<= {config.max_blast_radius}",
                detail=f"Blast Radius score {result.blast_radius.score}/100 ({result.blast_radius.grade})",
            )
        )

    if config.fail_on_severity is not None:
        hits = [f for f in active if f.severity.rank >= config.fail_on_severity.rank]
        checks.append(
            PolicyGateCheck(
                name="fail_on_severity",
                passed=len(hits) == 0,
                actual=str(len(hits)),
                threshold=f"0 at >= {config.fail_on_severity.value}",
                detail=f"{len(hits)} active finding(s) at or above {config.fail_on_severity.value}",
            )
        )

    if config.fail_on_chains:
        checks.append(
            PolicyGateCheck(
                name="fail_on_chains",
                passed=len(chains) == 0,
                actual=str(len(chains)),
                threshold="0 attack chains",
                detail=f"{len(chains)} multi-hop attack chain(s) detected",
            )
        )

    if config.block_escalation:
        checks.append(
            PolicyGateCheck(
                name="block_escalation",
                passed=esc_count == 0,
                actual=str(esc_count),
                threshold="0 escalation edges",
                detail=f"{esc_count} IAM/RBAC privilege escalation edge(s)",
            )
        )

    overall = all(c.passed for c in checks)
    return PolicyGateResult(
        passed=overall,
        blast_radius_score=result.blast_radius.score,
        blast_radius_grade=result.blast_radius.grade,
        active_findings=len(active),
        attack_chains=len(chains),
        escalation_edges=esc_count,
        checks=checks,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_attestation_document(
    result: ScanResult,
    gate_result: PolicyGateResult,
    config: PolicyGateConfig,
) -> dict[str, Any]:
    """Build an offline tamper-evident in-toto v1 / SLSA-style JSON attestation."""
    root = Path(result.root_dir) if result.root_dir else None
    seen_files = sorted({f.location.file_path for f in result.findings})
    subjects: list[dict[str, Any]] = []
    if root is not None:
        for rel in seen_files:
            candidate = root / rel
            if candidate.is_file():
                subjects.append({"name": rel, "digest": {"sha256": _sha256_file(candidate)}})

    payload: dict[str, Any] = {
        "tool": {"name": "infera", "version": __version__},
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "target_path": result.target_path,
        "verdict": "PASS" if gate_result.passed else "FAIL",
        "policy": config.model_dump(mode="json"),
        "summary": {
            "scanned_files": result.scanned_files,
            "resources": result.resource_count,
            "edges": result.edge_count,
            "rule_count": result.rule_count,
            "active_findings": gate_result.active_findings,
            "attack_chains": gate_result.attack_chains,
            "escalation_edges": gate_result.escalation_edges,
            "blast_radius_score": gate_result.blast_radius_score,
            "blast_radius_grade": gate_result.blast_radius_grade,
        },
        "checks": [c.model_dump(mode="json") for c in gate_result.checks],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://infera.dev/attestation/policy-gate/v1",
        "subject": subjects,
        "predicate": payload,
        "integrity": {"algorithm": "sha256", "payload_digest": digest},
    }


def write_attestation(doc: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")


def render_gate_terminal(gate_result: PolicyGateResult) -> str:
    buf = io.StringIO()
    console = Console(file=buf, width=112, legacy_windows=True)
    verdict = "[green]PASS[/green]" if gate_result.passed else "[red]FAIL[/red]"
    console.print(
        Panel(
            f"[bold]Infera Policy Gate:[/bold] {verdict}\n"
            f"Blast Radius: {gate_result.blast_radius_score}/100 ({gate_result.blast_radius_grade}) | "
            f"Active: {gate_result.active_findings} | Chains: {gate_result.attack_chains} | "
            f"Escalations: {gate_result.escalation_edges}",
            border_style="green" if gate_result.passed else "red",
            box=box.ASCII,
        )
    )
    table = Table(title="Policy Checks", box=box.ASCII)
    table.add_column("Check", width=18)
    table.add_column("Status", width=8)
    table.add_column("Actual", width=10)
    table.add_column("Threshold", width=22)
    table.add_column("Detail", overflow="fold")
    for c in gate_result.checks:
        st = "[green]PASS[/green]" if c.passed else "[red]FAIL[/red]"
        table.add_row(c.name, st, c.actual, c.threshold, c.detail)
    console.print(table)
    return buf.getvalue()


def render_gate_json(gate_result: PolicyGateResult) -> str:
    return json.dumps(gate_result.model_dump(mode="json"), indent=2)
