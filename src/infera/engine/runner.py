"""Scan orchestration engine: discovery -> parsing -> graph -> rules -> suppressions -> blast radius."""

from __future__ import annotations

import fnmatch
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field

from infera.config import InferaConfig
from infera.engine.baseline import BaselineFile, apply_baseline, compute_finding_fingerprint
from infera.engine.git_diff import GitDiffSummary, filter_findings_to_changed_files
from infera.engine.suppressions import (
    InlineIgnoreDirective,
    apply_suppressions,
    scan_inline_ignores,
)
from infera.graph.blast_radius import analyze_blast_radius
from infera.graph.builder import GraphBuilder
from infera.models.finding import Finding, Severity
from infera.models.graph import BlastRadiusReport, InfrastructureGraph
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
    elapsed_ms: int = 0
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    parse_errors: list[str] = Field(default_factory=list)
    graph: InfrastructureGraph = Field(default_factory=InfrastructureGraph)
    blast_radius: BlastRadiusReport = Field(default_factory=BlastRadiusReport)
    git_diff: GitDiffSummary | None = None

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed and not f.baselined]

    @property
    def suppressed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed]

    @property
    def baselined_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.baselined and not f.suppressed]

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


def _parse_single_file(
    file_path: Path,
    root_dir: Path,
    parsers: list[BaseParser],
) -> tuple[bool, list[ResourceNode], list[InlineIgnoreDirective], str | None]:
    matched_parser: BaseParser | None = None
    for parser in parsers:
        if parser.can_parse(file_path):
            matched_parser = parser
            break
    if matched_parser is None:
        return (False, [], [], None)

    rel_path = to_posix_relpath(file_path, root_dir)
    directives = scan_inline_ignores(file_path, rel_path)
    try:
        parsed_nodes = matched_parser.parse(file_path, root_dir=root_dir)
        return (True, parsed_nodes, directives, None)
    except Exception as exc:
        return (True, [], directives, f"{rel_path}: {exc}")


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
        helm_values: list[Path] | None = None,
        baseline: BaselineFile | None = None,
        git_diff_base: str | None = None,
        git_changed_files: list[str] | None = None,
        workers: int = 1,
        today: date | None = None,
    ) -> ScanResult:
        t0 = time.perf_counter()
        cfg = config or InferaConfig()
        excludes = [*cfg.exclude_paths, *(extra_excludes or [])]
        root_dir = target if target.is_dir() else target.parent
        files = _discover_files(target, excludes)
        active_parsers = (
            default_parsers(var_files=var_files, helm_values=helm_values)
            if (var_files or helm_values)
            else self.parsers
        )

        nodes: list[ResourceNode] = []
        inline_directives: list[InlineIgnoreDirective] = []
        parse_errors: list[str] = []
        scanned_files = 0

        if workers > 1 and len(files) > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                outcomes = list(
                    pool.map(lambda p: _parse_single_file(p, root_dir, active_parsers), files)
                )
        else:
            outcomes = [_parse_single_file(p, root_dir, active_parsers) for p in files]

        for matched, parsed_nodes, directives, err in outcomes:
            if not matched:
                continue
            scanned_files += 1
            nodes.extend(parsed_nodes)
            inline_directives.extend(directives)
            if err is not None:
                parse_errors.append(err)

        # Sort nodes deterministically before graph construction.
        nodes.sort(key=lambda n: (n.location.file_path, n.location.start_line, n.address))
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
        all_findings = [
            f.model_copy(update={"fingerprint": compute_finding_fingerprint(f)})
            for f in supp_outcome.findings
        ]

        if baseline is not None:
            all_findings = apply_baseline(all_findings, baseline)

        full_blast_radius = analyze_blast_radius(graph, all_findings)
        git_diff_summary: GitDiffSummary | None = None
        if git_diff_base is not None and git_changed_files is not None:
            touched = filter_findings_to_changed_files(
                [f for f in all_findings if not f.suppressed and not f.baselined],
                git_changed_files,
            )
            touched_chains = [f for f in touched if f.rule_id.startswith("INF-CHN-")]
            # Compute baseline score excluding touched findings to report exact delta.
            touched_fps = {f.fingerprint for f in touched}
            prior_findings = [f for f in all_findings if f.fingerprint not in touched_fps]
            prior_br = analyze_blast_radius(graph, prior_findings)
            git_diff_summary = GitDiffSummary(
                base_ref=git_diff_base,
                changed_files=git_changed_files,
                touched_findings=len(touched),
                touched_attack_chains=len(touched_chains),
                blast_radius_delta=full_blast_radius.score - prior_br.score,
            )
            all_findings = touched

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

        elapsed_ms = round((time.perf_counter() - t0) * 1000)
        return ScanResult(
            target_path=to_posix_relpath(target, None),
            root_dir=str(root_dir.resolve()),
            scanned_files=scanned_files,
            resource_count=len(graph.nodes),
            edge_count=len(graph.edges),
            rule_count=len(self.registry.get_all_metadata()),
            elapsed_ms=elapsed_ms,
            findings=all_findings,
            warnings=supp_outcome.warnings,
            parse_errors=parse_errors,
            graph=graph,
            blast_radius=full_blast_radius,
            git_diff=git_diff_summary,
        )
