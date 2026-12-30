"""Built-in curated security policy packs for `--pack` scanning."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PolicyPack:
    """Named collection of rules aligned to a specific governance or risk goal."""

    name: str
    description: str
    rule_ids: frozenset[str]


POLICY_PACKS: dict[str, PolicyPack] = {
    "eu-ai-act-high-risk": PolicyPack(
        name="eu-ai-act-high-risk",
        description="EU AI Act Art. 10/12/15 controls: data governance, logging, encryption, guardrails, and supply-chain integrity.",
        rule_ids=frozenset(
            {
                "INF-AWS-003", "INF-AWS-004", "INF-AWS-005", "INF-AWS-006", "INF-AWS-007",
                "INF-AWS-009", "INF-AWS-010", "INF-AWS-012", "INF-AWS-013",
                "INF-GCP-003", "INF-GCP-004", "INF-GCP-005", "INF-GCP-006", "INF-GCP-007",
                "INF-AZR-003", "INF-AZR-005", "INF-AZR-006", "INF-AZR-008",
                "INF-VDB-001", "INF-VDB-002", "INF-VDB-003",
                "INF-MLO-001", "INF-MLO-002",
                "INF-STF-001", "INF-STF-002", "INF-STF-003",
                "INF-DCK-002", "INF-DCK-003", "INF-DCK-004",
                "INF-APP-001", "INF-APP-002", "INF-APP-005", "INF-APP-006",
                "INF-NET-002", "INF-NET-003", "INF-NET-005",
                "INF-SUP-003", "INF-SUP-004", "INF-SUP-005",
                "INF-PRM-001", "INF-PRM-004",
                "INF-DAT-001", "INF-DAT-002", "INF-DAT-003",
                "INF-KST-001", "INF-KST-002", "INF-KST-003",
                "INF-CHN-001", "INF-CHN-002", "INF-CHN-003", "INF-CHN-008", "INF-CHN-009",
                "INF-CHN-010", "INF-CHN-013", "INF-CHN-014", "INF-CHN-019", "INF-CHN-020",
                "INF-CHN-023", "INF-CHN-025", "INF-CHN-027", "INF-CHN-028", "INF-CHN-030",
            }
        ),
    ),
    "zero-trust-agentic": PolicyPack(
        name="zero-trust-agentic",
        description="Agentic AI, MCP servers, AI gateways, Python agent AST tools, IAM/RBAC escalation, and CI/CD OIDC chains.",
        rule_ids=frozenset(
            {
                "INF-AGT-001", "INF-AGT-002", "INF-AGT-003", "INF-AGT-004", "INF-AGT-005",
                "INF-APP-001", "INF-APP-002", "INF-APP-003", "INF-APP-004", "INF-APP-005", "INF-APP-006",
                "INF-DCK-001", "INF-DCK-003", "INF-DCK-004",
                "INF-CICD-001", "INF-CICD-002", "INF-CICD-003", "INF-CICD-004",
                "INF-IAM-001", "INF-IAM-002", "INF-IAM-003", "INF-IAM-004", "INF-IAM-005",
                "INF-AWS-006", "INF-AWS-008", "INF-AZR-002", "INF-K8S-001", "INF-K8S-002", "INF-K8S-003",
                "INF-TS-001", "INF-TS-002", "INF-TS-003", "INF-TS-004", "INF-TS-005",
                "INF-NET-001", "INF-NET-002", "INF-NET-003", "INF-NET-004",
                "INF-SUP-001", "INF-SUP-002",
                "INF-PRM-001", "INF-PRM-002", "INF-PRM-003", "INF-PRM-004",
                "INF-SEC-001", "INF-SEC-002", "INF-SEC-003",
                "INF-XFL-001", "INF-XFL-002",
                "INF-CHN-002", "INF-CHN-004", "INF-CHN-005", "INF-CHN-006", "INF-CHN-007",
                "INF-CHN-011", "INF-CHN-012", "INF-CHN-013", "INF-CHN-014",
                "INF-CHN-016", "INF-CHN-017", "INF-CHN-018",
                "INF-CHN-021", "INF-CHN-022", "INF-CHN-024", "INF-CHN-026", "INF-CHN-029",
            }
        ),
    ),
    "finops-gpu": PolicyPack(
        name="finops-gpu",
        description="GPU autoscaling bounds, rate/budget limits, idle auto-shutdown, job timeouts, and Denial-of-Wallet chains.",
        rule_ids=frozenset(
            {
                "INF-FIN-001", "INF-FIN-002", "INF-FIN-003", "INF-FIN-004",
                "INF-MLO-003", "INF-MLO-004",
                "INF-PRM-002",
                "INF-K8S-001", "INF-K8S-003",
                "INF-AGT-004",
                "INF-CHN-004", "INF-CHN-015",
            }
        ),
    ),
}


def resolve_pack_rule_ids(pack_names: list[str]) -> set[str]:
    """Resolve one or more comma-separated policy pack names to a union of rule IDs."""
    selected: set[str] = set()
    for raw in pack_names:
        for name in raw.split(","):
            key = name.strip().lower()
            if not key:
                continue
            pack = POLICY_PACKS.get(key)
            if pack is None:
                available = ", ".join(sorted(POLICY_PACKS))
                raise ValueError(f"Unknown policy pack '{key}'. Available packs: {available}")
            selected.update(pack.rule_ids)
    return selected


def compute_disabled_for_packs(all_rule_ids: set[str], pack_names: list[str]) -> set[str]:
    """Return rule IDs to disable so only rules in the selected pack(s) execute."""
    allowed = resolve_pack_rule_ids(pack_names)
    return {rid for rid in all_rule_ids if rid not in allowed}
