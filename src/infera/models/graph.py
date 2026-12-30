"""Cross-resource infrastructure dependency graph models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from infera.models.finding import Severity
from infera.models.resource import ResourceNode


class NodeRole(StrEnum):
    """Security graph classification for blast-radius prioritization."""

    ENTRY_POINT = "entry_point"
    PIVOT = "pivot"
    CROWN_JEWEL = "crown_jewel"
    STANDARD = "standard"


class ChokepointInsight(BaseModel):
    """Remediation ROI insight for a node breaking multiple attack chains."""

    node_id: str
    node_address: str
    node_role: NodeRole
    chains_broken: int
    total_chains: int
    reduction_pct: float
    downstream_crown_jewels: int
    summary: str


class OptimalFixStep(BaseModel):
    """Single step in the mathematically optimal k-fix remediation plan."""

    rank: int = Field(ge=1)
    node_id: str
    node_address: str
    node_role: NodeRole
    incremental_chains_broken: int = 0
    cumulative_chains_broken: int = 0
    total_chains: int = 0
    cumulative_reduction_pct: float = 0.0
    dominator_coverage: int = 0
    betweenness: float = 0.0


class RiskCurvePoint(BaseModel):
    """Cumulative risk-reduction curve point after applying step k fixes."""

    step: int = Field(ge=0)
    fix_label: str
    score: int = Field(default=0, ge=0, le=100)
    grade: str = "A"
    chains_remaining: int = 0
    chains_broken: int = 0
    crown_jewels_protected: int = 0
    risk_eliminated_pct: float = 0.0


class BlastRadiusReport(BaseModel):
    """Deterministic blast-radius scoring and chokepoint prioritization."""

    score: int = Field(default=0, ge=0, le=100)
    grade: str = "A"
    total_chains: int = 0
    entry_point_count: int = 0
    pivot_count: int = 0
    crown_jewel_count: int = 0
    node_roles: dict[str, NodeRole] = Field(default_factory=dict)
    downstream_impact: dict[str, int] = Field(default_factory=dict)
    chokepoints: list[ChokepointInsight] = Field(default_factory=list)
    optimal_plan: list[OptimalFixStep] = Field(default_factory=list)
    risk_curve: list[RiskCurvePoint] = Field(default_factory=list)
    betweenness_centrality: dict[str, float] = Field(default_factory=dict)
    dominators: dict[str, list[str]] = Field(default_factory=dict)


class EdgeType(StrEnum):
    """Semantic relationship types linking infrastructure resources."""

    ASSUMES_ROLE = "assumes_role"
    ATTACHES_POLICY = "attaches_policy"
    ACCESSES_STORAGE = "accesses_storage"
    REFERENCES = "references"
    EXPOSES_WORKLOAD = "exposes_workload"
    CONNECTS_TO = "connects_to"
    USES_SERVICE_ACCOUNT = "uses_service_account"
    MOUNTS_VOLUME = "mounts_volume"
    ESCALATES_TO = "escalates_to"
    DEPLOYS_IMAGE = "deploys_image"
    PACKAGES_CODE = "packages_code"
    LATERAL_MOVEMENT = "lateral_movement"
    NETWORK_EXPOSES = "network_exposes"


class KillChainPhase(BaseModel):
    """Single phase in a deterministic MITRE ATLAS kill-chain narrative."""

    phase: str
    technique: str
    resource: str
    location: str
    detail: str


class KillChainNarrative(BaseModel):
    """Structured red-team kill-chain narrative with blue-team verification notes."""

    chain_rule_id: str
    title: str
    severity: Severity
    resource_address: str
    phases: list[KillChainPhase] = Field(default_factory=list)
    blue_team_checks: list[str] = Field(default_factory=list)


class ResourceEdge(BaseModel):
    """Directed edge between two normalized resource nodes."""

    source_id: str
    target_id: str
    edge_type: EdgeType
    label: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AttackChain(BaseModel):
    """Multi-hop attack path identified across the infrastructure graph."""

    chain_id: str
    rule_id: str
    title: str
    severity: Severity
    node_ids: list[str] = Field(default_factory=list)
    node_addresses: list[str] = Field(default_factory=list)
    edges: list[ResourceEdge] = Field(default_factory=list)
    impact: str


class InfrastructureGraph(BaseModel):
    """Directed graph of normalized resources and cross-resource edges."""

    nodes: dict[str, ResourceNode] = Field(default_factory=dict)
    edges: list[ResourceEdge] = Field(default_factory=list)

    def add_node(self, node: ResourceNode) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: ResourceEdge) -> None:
        for existing in self.edges:
            if (
                existing.source_id == edge.source_id
                and existing.target_id == edge.target_id
                and existing.edge_type == edge.edge_type
                and existing.label == edge.label
            ):
                return
        self.edges.append(edge)

    def outgoing(
        self,
        node_id: str,
        edge_types: set[EdgeType] | None = None,
    ) -> list[ResourceEdge]:
        return [
            edge
            for edge in self.edges
            if edge.source_id == node_id
            and (edge_types is None or edge.edge_type in edge_types)
        ]

    def incoming(
        self,
        node_id: str,
        edge_types: set[EdgeType] | None = None,
    ) -> list[ResourceEdge]:
        return [
            edge
            for edge in self.edges
            if edge.target_id == node_id
            and (edge_types is None or edge.edge_type in edge_types)
        ]

    def get_by_type(self, *resource_types: str) -> list[ResourceNode]:
        targets = set(resource_types)
        return [
            node for node in self.nodes.values() if node.resource_type in targets
        ]

    def get_by_address(
        self,
        address: str,
        scope: str | None = None,
    ) -> ResourceNode | None:
        if scope is not None:
            candidate = self.nodes.get(f"{scope}::{address}")
            if candidate is not None:
                return candidate
        matches = [
            node for node in self.nodes.values() if node.address == address
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1 and scope is not None:
            for match in matches:
                if match.metadata.get("scope") == scope:
                    return match
        return matches[0] if len(matches) == 1 else None
