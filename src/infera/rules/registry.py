"""Deterministic rule registry and metadata catalog."""

from __future__ import annotations

import fnmatch
from collections.abc import Callable
from dataclasses import dataclass

from infera.models.finding import Finding, RuleMetadata
from infera.models.graph import InfrastructureGraph
from infera.models.resource import ResourceNode

RuleFunc = Callable[[ResourceNode, InfrastructureGraph], list[Finding]]
ChainRuleFunc = Callable[[InfrastructureGraph], list[Finding]]


@dataclass(frozen=True)
class RegisteredRule:
    """Pairs static RuleMetadata with its deterministic evaluation function."""

    metadata: RuleMetadata
    evaluator: RuleFunc | None = None
    chain_evaluator: ChainRuleFunc | None = None


class RuleRegistry:
    """Ordered registry of single-resource and cross-resource graph rules."""

    def __init__(self) -> None:
        self._rules: dict[str, RegisteredRule] = {}

    def register_rule(self, metadata: RuleMetadata, evaluator: RuleFunc) -> None:
        if metadata.rule_id in self._rules:
            raise ValueError(f"Duplicate rule ID: {metadata.rule_id}")
        self._rules[metadata.rule_id] = RegisteredRule(
            metadata=metadata,
            evaluator=evaluator,
        )

    def register_chain_rule(
        self,
        metadata: RuleMetadata,
        evaluator: ChainRuleFunc,
    ) -> None:
        if metadata.rule_id in self._rules:
            raise ValueError(f"Duplicate rule ID: {metadata.rule_id}")
        self._rules[metadata.rule_id] = RegisteredRule(
            metadata=metadata.model_copy(update={"is_chain_rule": True}),
            chain_evaluator=evaluator,
        )

    def get_rule(self, rule_id: str) -> RegisteredRule | None:
        return self._rules.get(rule_id)

    def get_all_metadata(self) -> list[RuleMetadata]:
        return [
            self._rules[rule_id].metadata
            for rule_id in sorted(self._rules)
        ]

    def evaluate_resource_rules(
        self,
        graph: InfrastructureGraph,
        disabled_rules: set[str] | None = None,
    ) -> list[Finding]:
        disabled = disabled_rules or set()
        findings: list[Finding] = []
        for rule_id in sorted(self._rules):
            if rule_id in disabled:
                continue
            entry = self._rules[rule_id]
            if entry.evaluator is None:
                continue
            targets = entry.metadata.target_types
            for node in graph.nodes.values():
                if "*" in targets or any(
                    fnmatch.fnmatch(node.resource_type, pat) for pat in targets
                ):
                    findings.extend(entry.evaluator(node, graph))
        return findings

    def evaluate_chain_rules(
        self,
        graph: InfrastructureGraph,
        disabled_rules: set[str] | None = None,
    ) -> list[Finding]:
        disabled = disabled_rules or set()
        findings: list[Finding] = []
        for rule_id in sorted(self._rules):
            if rule_id in disabled:
                continue
            entry = self._rules[rule_id]
            if entry.chain_evaluator is None:
                continue
            findings.extend(entry.chain_evaluator(graph))
        return findings
