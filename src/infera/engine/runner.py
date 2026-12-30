"""Scan orchestration engine: discovery -> parsing -> graph -> rules -> suppressions -> blast radius."""

from __future__ import annotations

import fnmatch
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field

from infera.config import InferaConfig
from infera.engine.baseline import BaselineFile, apply_baseline, compute_finding_fingerprint
from infera.engine.cache import DEFAULT_CACHE_DIR_NAME, ParseCache, sha256_file
from infera.engine.diagnostics import enrich_findings_with_diagnostics
from infera.engine.git_diff import GitDiffSummary, filter_findings_to_changed_files
from infera.engine.suppressions import (
    InlineIgnoreDirective,
    apply_suppressions,
    scan_inline_ignores,
)
from infera.graph.blast_radius import analyze_blast_radius
from infera.graph.builder import GraphBuilder
from infera.graph.narratives import generate_kill_chain_narratives
from infera.models.finding import Finding, Severity
from infera.models.graph import BlastRadiusReport, InfrastructureGraph, KillChainNarrative
from infera.models.resource import ResourceNode
from infera.parsers import BaseParser, default_parsers, supplemental_parsers
from infera.parsers.base import to_posix_relpath
from infera.parsers.cross_file import analyze_cross_file_flows
from infera.parsers.secrets_entropy import scan_git_history_secrets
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
    narratives: list[KillChainNarrative] = Field(default_factory=list)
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
    target_str = str(target)
    for dirpath, dirnames, filenames in os.walk(target_str):
        dirnames[:] = sorted(d for d in dirnames if d not in _DEFAULT_IGNORE_DIRS)
        if not filenames:
            continue
        rel_dir = os.path.relpath(dirpath, target_str).replace("\\", "/")
        for fname in sorted(filenames):
            rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            if exclude_patterns and _is_excluded(rel, exclude_patterns):
                continue
            discovered.append(Path(dirpath) / fname)
    return discovered


def _infer_repo_root(file_path: Path, base_dir: Path, default_label: str) -> str:
    """Detect logical repo boundary via `.infera-repo` marker or explicit multi-repo label."""
    cur = file_path.resolve().parent
    base_res = base_dir.resolve()
    while cur != base_res and base_res in cur.parents:
        if (cur / ".infera-repo").is_file():
            return cur.name
        cur = cur.parent
    if (base_res / ".infera-repo").is_file():
        return base_res.name
    return default_label


def _parse_single_file(
    file_path: Path,
    root_dir: Path,
    parsers: list[BaseParser],
    *,
    extra_parsers: list[BaseParser] | None = None,
    repo_label: str = "",
    path_prefix: str = "",
    parse_cache: ParseCache | None = None,
) -> tuple[bool, list[ResourceNode], list[InlineIgnoreDirective], str | None]:
    matched_parser: BaseParser | None = None
    for parser in parsers:
        if parser.can_parse(file_path):
            matched_parser = parser
            break

    matched_extras = [p for p in (extra_parsers or []) if p.can_parse(file_path)]
    if matched_parser is None and not matched_extras:
        return (False, [], [], None)

    rel_path = to_posix_relpath(file_path, root_dir)
    display_rel = f"{path_prefix}/{rel_path}" if path_prefix else rel_path
    digest = ""
    if parse_cache is not None and file_path.is_file():
        try:
            digest = sha256_file(file_path)
            cached = parse_cache.get(display_rel, digest)
            if cached is not None:
                c_matched, c_nodes, c_dirs = cached
                return (c_matched, c_nodes, c_dirs, None)
        except OSError:
            digest = ""

    directives = scan_inline_ignores(file_path, display_rel)
    logical_repo = _infer_repo_root(file_path, root_dir, repo_label)
    parsed_nodes: list[ResourceNode] = []
    err_msg: str | None = None
    if matched_parser is not None:
        try:
            parsed_nodes.extend(matched_parser.parse(file_path, root_dir=root_dir))
        except Exception as exc:
            err_msg = f"{display_rel}: {exc}"
    for extra in matched_extras:
        try:
            parsed_nodes.extend(extra.parse(file_path, root_dir=root_dir))
        except Exception as exc:
            if err_msg is None:
                err_msg = f"{display_rel}: {exc}"

    if not parsed_nodes and matched_parser is None:
        if parse_cache is not None and digest and err_msg is None:
            parse_cache.put(display_rel, digest, False, [], directives)
        return (False, [], directives, err_msg)

    adjusted: list[ResourceNode] = []
    for n in parsed_nodes:
        loc = n.location.model_copy(update={"file_path": display_rel}) if path_prefix else n.location
        meta = dict(n.metadata)
        nid = n.id
        if path_prefix:
            scoped_val = f"{path_prefix}/{meta.get('scope', '.')}".replace("/.", "")
            meta["scope"] = scoped_val
            nid = f"{scoped_val}::{n.address}"
        adjusted.append(n.model_copy(update={"id": nid, "location": loc, "repo_root": logical_repo, "metadata": meta}))
    if parse_cache is not None and digest and err_msg is None:
        parse_cache.put(display_rel, digest, True, adjusted, directives)
    return (True, adjusted, directives, err_msg)


class ScanRunner:
    """Orchestrates deterministic offline scanning end-to-end."""

    def __init__(
        self,
        *,
        parsers: list[BaseParser] | None = None,
        extra_parsers: list[BaseParser] | None = None,
        registry: RuleRegistry | None = None,
    ) -> None:
        self.parsers = parsers if parsers is not None else default_parsers()
        self.extra_parsers = extra_parsers if extra_parsers is not None else (
            [] if parsers is not None else supplemental_parsers()
        )
        self.registry = registry if registry is not None else build_default_registry()
        self.graph_builder = GraphBuilder()

    def scan(
        self,
        target: Path | list[Path],
        *,
        config: InferaConfig | None = None,
        extra_excludes: list[str] | None = None,
        extra_disabled_rules: set[str] | None = None,
        min_severity: Severity | None = None,
        include_chains: bool = True,
        var_files: list[Path] | None = None,
        helm_values: list[Path] | None = None,
        baseline: BaselineFile | None = None,
        git_diff_base: str | None = None,
        git_changed_files: list[str] | None = None,
        scan_git_history: int = 0,
        workers: int = 1,
        use_cache: bool = False,
        cache_dir: Path | None = None,
        today: date | None = None,
    ) -> ScanResult:
        t0 = time.perf_counter()
        cfg = config or InferaConfig()
        excludes = [*cfg.exclude_paths, *(extra_excludes or [])]
        targets = [target] if isinstance(target, Path) else list(target)
        is_multi = len(targets) > 1
        primary = targets[0]
        root_dir = primary if primary.is_dir() else primary.parent
        active_parsers = (
            default_parsers(var_files=var_files, helm_values=helm_values)
            if (var_files or helm_values)
            else self.parsers
        )

        # Build (file_path, root_dir, repo_label, path_prefix) tuples.
        work_items: list[tuple[Path, Path, str, str]] = []
        for t in targets:
            t_root = t if t.is_dir() else t.parent
            label = t_root.name if is_multi else ""
            prefix = t_root.name if is_multi else ""
            for fpath in _discover_files(t, excludes):
                work_items.append((fpath, t_root, label, prefix))

        nodes: list[ResourceNode] = []
        inline_directives: list[InlineIgnoreDirective] = []
        parse_errors: list[str] = []
        scanned_files = 0

        parse_cache: ParseCache | None = None
        if use_cache and not var_files and not helm_values:
            resolved_cache_dir = cache_dir if cache_dir is not None else (root_dir / DEFAULT_CACHE_DIR_NAME)
            parse_cache = ParseCache(resolved_cache_dir)

        if workers > 1 and len(work_items) > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                outcomes = list(
                    pool.map(
                        lambda item: _parse_single_file(
                            item[0],
                            item[1],
                            active_parsers,
                            extra_parsers=self.extra_parsers,
                            repo_label=item[2],
                            path_prefix=item[3],
                            parse_cache=parse_cache,
                        ),
                        work_items,
                    )
                )
        else:
            outcomes = [
                _parse_single_file(
                    item[0],
                    item[1],
                    active_parsers,
                    extra_parsers=self.extra_parsers,
                    repo_label=item[2],
                    path_prefix=item[3],
                    parse_cache=parse_cache,
                )
                for item in work_items
            ]

        if parse_cache is not None:
            parse_cache.save()

        for matched, parsed_nodes, directives, err in outcomes:
            if not matched:
                continue
            scanned_files += 1
            nodes.extend(parsed_nodes)
            inline_directives.extend(directives)
            if err is not None:
                parse_errors.append(err)

        if scan_git_history > 0:
            for t in targets:
                t_label = t.name if is_multi else ""
                for sn in scan_git_history_secrets(t, commits=scan_git_history):
                    nodes.append(sn.model_copy(update={"repo_root": t_label}) if t_label else sn)

        nodes.extend(analyze_cross_file_flows(work_items))

        # Sort nodes deterministically before graph construction.
        nodes.sort(key=lambda n: (n.location.file_path, n.location.start_line, n.address))
        graph: InfrastructureGraph = self.graph_builder.build(nodes)
        disabled = {r.upper() for r in cfg.disabled_rules} | {
            r.upper() for r in (extra_disabled_rules or set())
        }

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
            touched_fps = {f.fingerprint for f in touched}
            prior_findings = [f for f in all_findings if f.fingerprint not in touched_fps]
            prior_br = analyze_blast_radius(graph, prior_findings, _compute_optimization=False)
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

        extra_roots = {t.name: (t if t.is_dir() else t.parent) for t in targets} if is_multi else None
        all_findings = enrich_findings_with_diagnostics(all_findings, root_dir, extra_roots=extra_roots)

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

        target_display = (
            ", ".join(to_posix_relpath(t, None) for t in targets)
            if is_multi
            else to_posix_relpath(primary, None)
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000)
        scan_result = ScanResult(
            target_path=target_display,
            root_dir=str(root_dir.resolve()),
            scanned_files=scanned_files,
            resource_count=len(graph.nodes),
            edge_count=len(graph.edges),
            rule_count=len(self.registry.get_all_metadata()) - len(disabled),
            elapsed_ms=elapsed_ms,
            findings=all_findings,
            warnings=supp_outcome.warnings,
            parse_errors=parse_errors,
            graph=graph,
            blast_radius=full_blast_radius,
            git_diff=git_diff_summary,
        )
        return scan_result.model_copy(
            update={"narratives": generate_kill_chain_narratives(scan_result)}
        )
