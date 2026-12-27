"""Scan orchestration engine: discovery -> parsing -> graph -> rules -> suppressions."""

from __future__ import annotations

import fnmatch
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field

from infera.config import InferaConfig
from infera.engine.suppressions import (
    InlineIgnoreDirective,
    apply_suppressions,
    scan_inline_ignores,
)
from infera.graph.builder import GraphBuilder
from infera.models.finding import Finding, Severity
from infera.models.graph import InfrastructureGraph
from infera.models.resource import ResourceNode
from infera.parsers import BaseParser, default_parsers
from infera.parsers.base import to_posix_relpath
from infera.rules import RuleRegistry, build_default_registry

_DEFAULT_IGNORE_DIRS = frozenset(
    {
        ".git",
        ".terraform",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


class ScanResult(BaseModel):
    """Structured result of an Infera offline infrastructure scan."""

    target_path: str
    root_dir: str = ""
    scanned_files: int
    resource_count: int
    edge_count: int
    rule_count: int
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    parse_errors: list[str] = Field(default_factory=list)
    graph: InfrastructureGraph = Field(default_factory=InfrastructureGraph)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    @property
    def suppressed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed]

    @property
    def attack_chain_findings(self) -> list[Finding]:
        return [f for f in self.active_findings if f.rule_id.startswith("INF-CHN-")]

    def has_findings_at_or_above(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(f.severity.rank >= threshold.rank for f in self.active_findings)


def _is_excluded(rel_path: str, exclude_patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    for pat in exclude_patterns:
        norm_pat = pat.replace("\\", "/")
        if fnmatch.fnmatch(norm, norm_pat):
            return True
        if norm_pat.startswith("**/") and fnmatch.fnmatch(norm, norm_pat[3:]):
            return True
    return False


def _discover_files(target: Path, exclude_patterns: list[str]) -> list[Path]:
    if target.is_file():
        return [target]

    discovered: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _DEFAULT_IGNORE_DIRS for part in path.relative_to(target).parts):
            continue
        rel = to_posix_relpath(path, target)
        if _is_excluded(rel, exclude_patterns):
            continue
        discovered.append(path)
    return discovered


class ScanRunner:
    """Orchestrates deterministic offline scanning end-to-end."""

    def __init__(
        self,
        *,
        parsers: list[BaseParser] | None = None,
        registry: RuleRegistry | None = None,
    ) -> None:
        self.parsers = parsers if parsers is not None else default_parsers()
        self.registry = registry if registry is not None else build_default_registry()
        self.graph_builder = GraphBuilder()

    def scan(
        self,
        target: Path,
        *,
        config: InferaConfig | None = None,
        extra_excludes: list[str] | None = None,
        min_severity: Severity | None = None,
        include_chains: bool = True,
        var_files: list[Path] | None = None,
        today: date | None = None,
    ) -> ScanResult:
        cfg = config or InferaConfig()
        excludes = [*cfg.exclude_paths, *(extra_excludes or [])]
        root_dir = target if target.is_dir() else target.parent
        files = _discover_files(target, excludes)
        active_parsers = default_parsers(var_files=var_files) if var_files else self.parsers

        nodes: list[ResourceNode] = []
        inline_directives: list[InlineIgnoreDirective] = []
        parse_errors: list[str] = []
        scanned_files = 0

        for file_path in files:
            matched_parser: BaseParser | None = None
            for parser in active_parsers:
                if parser.can_parse(file_path):
                    matched_parser = parser
                    break
            if matched_parser is None:
                continue

            rel_path = to_posix_relpath(file_path, root_dir)
            scanned_files += 1
            inline_directives.extend(scan_inline_ignores(file_path, rel_path))
            try:
                nodes.extend(matched_parser.parse(file_path, root_dir=root_dir))
            except Exception as exc:
                parse_errors.append(f"{rel_path}: {exc}")

        graph: InfrastructureGraph = self.graph_builder.build(nodes)
        disabled = {r.upper() for r in cfg.disabled_rules}

        findings = self.registry.evaluate_resource_rules(graph, disabled_rules=disabled)
        if include_chains:
            findings.extend(
                self.registry.evaluate_chain_rules(graph, disabled_rules=disabled)
            )

        supp_outcome = apply_suppressions(
            findings,
            cfg,
            inline_directives,
            today=today,
        )
        all_findings = supp_outcome.findings

        if min_severity is not None:
            all_findings = [
                f for f in all_findings if f.severity.rank >= min_severity.rank
            ]

        all_findings.sort(
            key=lambda f: (
                -f.severity.rank,
                0 if not f.rule_id.startswith("INF-CHN-") else 1,
                f.rule_id,
                f.location.file_path,
                f.location.start_line,
                f.resource_address,
            )
        )

        return ScanResult(
            target_path=to_posix_relpath(target, None),
            root_dir=str(root_dir.resolve()),
            scanned_files=scanned_files,
            resource_count=len(graph.nodes),
            edge_count=len(graph.edges),
            rule_count=len(self.registry.get_all_metadata()),
            findings=all_findings,
            warnings=supp_outcome.warnings,
            parse_errors=parse_errors,
            graph=graph,
        )
