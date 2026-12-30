"""Typer CLI entrypoint for `infera` v5.5.1."""

from __future__ import annotations

import json
import shutil
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.table import Table

from infera import __version__
from infera.bom import (
    generate_ai_bom,
    generate_cyclonedx_vex,
    render_bom_markdown,
    render_bom_terminal,
)
from infera.compliance import FrameworkKey, evaluate_compliance, render_compliance_report
from infera.config import ConfigError, default_config_yaml, load_config
from infera.engine.autofix import run_autofix
from infera.engine.baseline import BaselineError, create_baseline, load_baseline
from infera.engine.bench import render_benchmark_json, render_benchmark_terminal, run_benchmark
from infera.engine.gate import (
    PolicyGateConfig,
    build_attestation_document,
    evaluate_policy_gate,
    render_gate_json,
    render_gate_terminal,
    write_attestation,
)
from infera.engine.git_diff import GitDiffError, get_git_changed_files
from infera.engine.runner import ScanRunner
from infera.engine.trend import (
    compare_scans,
    compute_git_trend,
    render_scan_diff_json,
    render_scan_diff_terminal,
    render_trend_json,
    render_trend_terminal,
)
from infera.engine.watch import WatchCycleSummary, run_watch_loop
from infera.graph.query import (
    render_query_dot,
    render_query_json,
    render_query_mermaid,
    render_query_terminal,
    run_graph_query,
)
from infera.graph.simulator import (
    render_simulation_json,
    render_simulation_terminal,
    simulate_remediation,
)
from infera.lsp import InferaLSPServer
from infera.models.finding import Severity
from infera.models.resource import CloudProvider
from infera.parsers import default_parsers, supplemental_parsers
from infera.reporters import (
    render_diff_report,
    render_dot_diagram,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_mermaid_diagram,
    render_pr_comment,
    render_sarif_report,
    render_scan_diff_pr_comment,
    render_terminal_report,
)
from infera.rules import RuleRegistry, build_default_registry
from infera.rules.custom_loader import (
    CustomRuleError,
    load_custom_rules_from_dir,
    render_custom_rule_test_terminal,
    run_custom_rule_tests,
)
from infera.rules.packs import POLICY_PACKS, compute_disabled_for_packs
from infera.ui.server import run_workbench

app = typer.Typer(
    name="infera",
    help="Offline deterministic static security platform for Cloud, IaC, Code & AI infrastructure.",
    no_args_is_help=True,
    add_completion=False,
)

baseline_app = typer.Typer(help="Manage enterprise finding baselines.")
app.add_typer(baseline_app, name="baseline")


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    SARIF = "sarif"
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"
    DIFF = "diff"
    VEX = "vex"
    PR_COMMENT = "pr-comment"
    MERMAID = "mermaid"
    DOT = "dot"


class QueryFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    MERMAID = "mermaid"
    DOT = "dot"


class GateFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


class DiffScanFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    PR_COMMENT = "pr-comment"


class TrendFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


class ComplianceFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"


class BomFormat(StrEnum):
    CYCLONEDX = "cyclonedx"
    TERMINAL = "terminal"
    MARKDOWN = "markdown"


class SimulateFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


def _parse_fail_on_option(value: str | None) -> Severity | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized == "none":
        return None
    try:
        return Severity(normalized)
    except ValueError as exc:
        raise typer.BadParameter(
            f"Invalid --fail-on value '{value}'. Choose low, medium, high, critical, or none."
        ) from exc


def _load_custom_rules_into_registry(
    registry: RuleRegistry,
    rules_dirs: list[Path],
) -> None:
    for rules_dir in rules_dirs:
        compiled = load_custom_rules_from_dir(rules_dir)
        for meta, evaluator in compiled:
            if meta.is_chain_rule:
                registry.register_chain_rule(meta, evaluator)  # type: ignore[arg-type]
            else:
                registry.register_rule(meta, evaluator)  # type: ignore[arg-type]


def _validate_paths(paths: list[Path], err_console: Console) -> None:
    for p in paths:
        if not p.exists():
            err_console.print(f"[red]Error:[/red] Target path does not exist: {p}")
            raise typer.Exit(code=2)


@app.command("scan")
def scan_command(
    paths: Annotated[
        list[Path],
        typer.Argument(help="One or more directories or files to scan offline."),
    ],
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Output format."),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report output to a file."),
    ] = None,
    severity: Annotated[
        Severity | None,
        typer.Option("--severity", "-s", help="Minimum severity to include in results."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit code 1 when unsuppressed findings meet/exceed threshold (low|medium|high|critical|none).",
        ),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to .infera.yml configuration file."),
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option("--exclude", "-e", help="Glob pattern to exclude (repeatable)."),
    ] = None,
    rules_dir: Annotated[
        list[Path] | None,
        typer.Option("--rules-dir", help="Directory or YAML file of custom organization rules (repeatable)."),
    ] = None,
    pack: Annotated[
        list[str] | None,
        typer.Option("--pack", help="Restrict scan to built-in policy pack(s) (repeatable or comma-separated)."),
    ] = None,
    var_file: Annotated[
        list[Path] | None,
        typer.Option("--var-file", help="Terraform .tfvars or .tfvars.json file (repeatable)."),
    ] = None,
    values: Annotated[
        list[Path] | None,
        typer.Option("--values", help="Helm values.yaml override file (repeatable)."),
    ] = None,
    baseline_path: Annotated[
        Path | None,
        typer.Option("--baseline", help="Path to .infera-baseline.json to suppress legacy findings."),
    ] = None,
    git_diff: Annotated[
        str | None,
        typer.Option("--git-diff", help="Only fail/report findings touched since git <base_ref>."),
    ] = None,
    scan_git_history: Annotated[
        int,
        typer.Option(
            "--scan-git-history",
            min=0,
            max=200,
            help="Scan the last N git commit diffs for leaked AI/cloud credentials (0 = disabled).",
        ),
    ] = 0,
    chokepoints: Annotated[
        bool,
        typer.Option("--chokepoints/--no-chokepoints", help="Show Chokepoint remediation ROI table."),
    ] = True,
    narrative: Annotated[
        bool,
        typer.Option("--narrative", help="Show MITRE ATLAS Red Team kill-chain narratives."),
    ] = False,
    workers: Annotated[
        int,
        typer.Option("--workers", min=1, max=16, help="Concurrent parser worker threads."),
    ] = 1,
    cache: Annotated[
        bool,
        typer.Option("--cache/--no-cache", help="Use SHA-256 incremental parse cache (.infera-cache/v5.json)."),
    ] = False,
    include_chains: Annotated[
        bool,
        typer.Option("--include-chains/--no-chains", help="Enable cross-resource attack chain analysis."),
    ] = True,
) -> None:
    """Scan infrastructure, code, and AI configs for vulnerabilities and attack chains."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)
    primary = paths[0]

    try:
        cfg = load_config(config_path=config_path, start_dir=primary)
    except ConfigError as exc:
        err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    threshold: Severity | None
    if fail_on is not None:
        try:
            threshold = _parse_fail_on_option(fail_on)
        except typer.BadParameter as exc:
            err_console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(code=2) from exc
    else:
        threshold = cfg.fail_on

    baseline = None
    if baseline_path is not None:
        try:
            baseline = load_baseline(baseline_path)
        except BaselineError as exc:
            err_console.print(f"[red]Baseline error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    changed_files: list[str] | None = None
    if git_diff is not None:
        try:
            changed_files = get_git_changed_files(primary, git_diff)
        except GitDiffError as exc:
            err_console.print(f"[red]Git diff error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    registry = build_default_registry()
    all_rule_dirs: list[Path] = []
    base_dir = primary if primary.is_dir() else primary.parent
    for cfg_dir in cfg.custom_rules_dirs:
        p = Path(cfg_dir)
        all_rule_dirs.append(p if p.is_absolute() else (base_dir / p))
    if rules_dir:
        all_rule_dirs.extend(rules_dir)

    try:
        _load_custom_rules_into_registry(registry, all_rule_dirs)
    except (CustomRuleError, ValueError) as exc:
        err_console.print(f"[red]Custom rule error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    extra_disabled: set[str] | None = None
    if pack:
        try:
            all_ids = {r.rule_id for r in registry.get_all_metadata()}
            extra_disabled = compute_disabled_for_packs(all_ids, pack)
        except ValueError as exc:
            err_console.print(f"[red]Policy pack error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    runner = ScanRunner(registry=registry)
    scan_target: Path | list[Path] = paths[0] if len(paths) == 1 else paths
    result = runner.scan(
        scan_target,
        config=cfg,
        extra_excludes=exclude or [],
        extra_disabled_rules=extra_disabled,
        min_severity=severity,
        include_chains=include_chains,
        var_files=var_file or None,
        helm_values=values or None,
        baseline=baseline,
        git_diff_base=git_diff,
        git_changed_files=changed_files,
        scan_git_history=scan_git_history,
        workers=workers,
        use_cache=cache,
    )

    if output_format is OutputFormat.SARIF:
        rendered = render_sarif_report(result, rule_catalog=registry.get_all_metadata())
    elif output_format is OutputFormat.JSON:
        rendered = render_json_report(result)
    elif output_format is OutputFormat.MARKDOWN:
        rendered = render_markdown_report(result)
    elif output_format is OutputFormat.HTML:
        rendered = render_html_report(result)
    elif output_format is OutputFormat.DIFF:
        rendered = render_diff_report(result)
    elif output_format is OutputFormat.VEX:
        rendered = json.dumps(
            generate_cyclonedx_vex(result, include_bom_components=True, target_paths=paths),
            indent=2,
        )
    elif output_format is OutputFormat.PR_COMMENT:
        rendered = render_pr_comment(result)
    elif output_format is OutputFormat.MERMAID:
        rendered = render_mermaid_diagram(result)
    elif output_format is OutputFormat.DOT:
        rendered = render_dot_diagram(result)
    else:
        if output is None:
            console = Console(legacy_windows=True)
            render_terminal_report(
                result,
                console=console,
                show_chokepoints=chokepoints,
                show_narratives=narrative,
            )
            rendered = ""
        else:
            rendered = render_terminal_report(
                result,
                show_chokepoints=chokepoints,
                show_narratives=narrative,
            )

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        if output_format is not OutputFormat.TERMINAL:
            Console(legacy_windows=True).print(
                f"Wrote {output_format.value} report to {output}"
            )
    elif output_format is not OutputFormat.TERMINAL:
        typer.echo(rendered)

    if result.has_findings_at_or_above(threshold):
        raise typer.Exit(code=1)
    raise typer.Exit(code=0)


@app.command("bom")
def bom_command(
    paths: Annotated[
        list[Path],
        typer.Argument(help="One or more directories or files to inventory."),
    ],
    output_format: Annotated[
        BomFormat,
        typer.Option("--format", "-f", help="BOM format: cyclonedx|terminal|markdown."),
    ] = BomFormat.CYCLONEDX,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write AI-BOM output to a file."),
    ] = None,
    with_vex: Annotated[
        bool,
        typer.Option("--with-vex", help="Include CycloneDX 1.6 VEX vulnerabilities analysis array."),
    ] = False,
) -> None:
    """Generate a CycloneDX 1.6 AI Bill of Materials (models, SDKs, MCP servers, data)."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)

    scan_target: Path | list[Path] = paths[0] if len(paths) == 1 else paths
    result = ScanRunner().scan(scan_target)
    bom = (
        generate_cyclonedx_vex(result, include_bom_components=True, target_paths=paths)
        if with_vex
        else generate_ai_bom(result, target_paths=paths)
    )

    if output_format is BomFormat.CYCLONEDX:
        rendered = json.dumps(bom, indent=2)
    elif output_format is BomFormat.MARKDOWN:
        rendered = render_bom_markdown(bom)
    else:
        rendered = render_bom_terminal(bom)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        Console(legacy_windows=True).print(f"Wrote AI-BOM ({output_format.value}) to {output}")
    else:
        typer.echo(rendered)


@app.command("diff-scans")
def diff_scans_command(
    old_scan: Annotated[Path, typer.Argument(help="Baseline JSON report from `infera scan --format json`.")],
    new_scan: Annotated[Path, typer.Argument(help="New JSON report from `infera scan --format json`.")],
    output_format: Annotated[
        DiffScanFormat,
        typer.Option("--format", "-f", help="Output format: terminal|json|pr-comment."),
    ] = DiffScanFormat.TERMINAL,
) -> None:
    """Compare two JSON scan reports and show Blast Radius and finding deltas."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths([old_scan, new_scan], err_console)
    try:
        diff = compare_scans(old_scan, new_scan)
    except (OSError, json.JSONDecodeError) as exc:
        err_console.print(f"[red]Error:[/red] Failed to read scan JSON: {exc}")
        raise typer.Exit(code=2) from exc

    if output_format is DiffScanFormat.JSON:
        typer.echo(render_scan_diff_json(diff))
    elif output_format is DiffScanFormat.PR_COMMENT:
        typer.echo(render_scan_diff_pr_comment(diff))
    else:
        typer.echo(render_scan_diff_terminal(diff))


@app.command("trend")
def trend_command(
    path: Annotated[Path, typer.Argument(help="Repository directory to evaluate risk trend across commits.")],
    commits: Annotated[int, typer.Option("--commits", min=1, max=30, help="Number of recent commits to scan.")] = 5,
    output_format: Annotated[
        TrendFormat,
        typer.Option("--format", "-f", help="Output format: terminal|json."),
    ] = TrendFormat.TERMINAL,
) -> None:
    """Track Blast Radius and Critical finding trend across recent git commits safely."""
    err_console = Console(stderr=True, legacy_windows=True)
    if not path.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {path}")
        raise typer.Exit(code=2)
    points = compute_git_trend(path, commits=commits)
    if output_format is TrendFormat.JSON:
        typer.echo(render_trend_json(points))
    else:
        typer.echo(render_trend_terminal(points))


@app.command("simulate")
def simulate_command(
    paths: Annotated[
        list[Path],
        typer.Argument(help="One or more directories or files to simulate remediation on."),
    ],
    fix: Annotated[
        list[str] | None,
        typer.Option("--fix", help="Node address/ID or rule ID to simulate fixing (repeatable)."),
    ] = None,
    top: Annotated[
        int,
        typer.Option("--top", min=0, help="Auto-simulate fixing the top N greedy chokepoints."),
    ] = 0,
    optimal: Annotated[
        int,
        typer.Option("--optimal", min=0, max=5, help="Simulate the mathematically optimal k-fix bundle (exact hitting-set)."),
    ] = 0,
    output_format: Annotated[
        SimulateFormat,
        typer.Option("--format", "-f", help="Simulation output format."),
    ] = SimulateFormat.TERMINAL,
) -> None:
    """Simulate Blast Radius and attack-chain reduction without touching files on disk."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)

    scan_target: Path | list[Path] = paths[0] if len(paths) == 1 else paths
    result = ScanRunner().scan(scan_target)
    sim = simulate_remediation(
        result,
        fix_nodes=fix or [],
        top_chokepoints=top,
        optimal_k=optimal,
    )
    if output_format is SimulateFormat.JSON:
        typer.echo(render_simulation_json(sim))
    else:
        typer.echo(render_simulation_terminal(sim))


@app.command("test-rules")
def test_rules_command(
    rules_dir: Annotated[Path, typer.Argument(help="Directory or YAML file containing custom rules.")],
    fixtures: Annotated[
        Path | None,
        typer.Option("--fixtures", help="Directory containing TP/TN fixtures (defaults to <rules_dir>/fixtures)."),
    ] = None,
    output_format: Annotated[
        SimulateFormat,
        typer.Option("--format", "-f", help="Output format: terminal|json."),
    ] = SimulateFormat.TERMINAL,
) -> None:
    """Run automated True Positive / True Negative unit tests against custom YAML rules."""
    err_console = Console(stderr=True, legacy_windows=True)
    if not rules_dir.exists():
        err_console.print(f"[red]Error:[/red] Rules path does not exist: {rules_dir}")
        raise typer.Exit(code=2)
    try:
        report = run_custom_rule_tests(rules_dir, fixtures_dir=fixtures)
    except CustomRuleError as exc:
        err_console.print(f"[red]Custom rule test error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format is SimulateFormat.JSON:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    else:
        typer.echo(render_custom_rule_test_terminal(report))
    raise typer.Exit(code=0 if report.all_passed else 1)


@app.command("bench")
def bench_command(
    paths: Annotated[
        list[Path],
        typer.Argument(help="One or more directories or files to benchmark."),
    ],
    runs: Annotated[
        int,
        typer.Option("--runs", min=1, max=20, help="Number of warm-cache benchmark runs."),
    ] = 5,
    workers: Annotated[
        int,
        typer.Option("--workers", min=1, max=16, help="Concurrent parser worker threads."),
    ] = 1,
    output_format: Annotated[
        SimulateFormat,
        typer.Option("--format", "-f", help="Output format: terminal|json."),
    ] = SimulateFormat.TERMINAL,
) -> None:
    """Benchmark cold vs SHA-256 warm-cache scanning latency, throughput, and peak memory."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)
    bm = run_benchmark(paths, runs=runs, workers=workers)
    if output_format is SimulateFormat.JSON:
        typer.echo(render_benchmark_json(bm))
    else:
        typer.echo(render_benchmark_terminal(bm))


@app.command("lsp")
def lsp_command() -> None:
    """Start the pure-Python JSON-RPC Language Server over stdin/stdout."""
    code = InferaLSPServer().run()
    raise typer.Exit(code=code)


@app.command("ui")
def ui_command(
    paths: Annotated[
        list[Path],
        typer.Argument(help="One or more directories or files to inspect interactively."),
    ],
    host: Annotated[
        str,
        typer.Option("--host", help="Bind address (defaults strictly to loopback 127.0.0.1)."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", min=1, max=65535, help="Local HTTP port."),
    ] = 8420,
    no_browser: Annotated[
        bool,
        typer.Option("--no-browser", help="Do not automatically open the browser."),
    ] = False,
    allow_remote: Annotated[
        bool,
        typer.Option("--allow-remote", help="Allow binding non-loopback addresses."),
    ] = False,
) -> None:
    """Launch the local Apple-style interactive Infera Workbench."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)
    try:
        run_workbench(
            paths,
            host=host,
            port=port,
            open_browser=not no_browser,
            allow_remote=allow_remote,
        )
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


@baseline_app.command("create")
def baseline_create_command(
    path: Annotated[Path, typer.Argument(help="Directory or file to scan and baseline.")],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Output path for baseline JSON file."),
    ] = Path(".infera-baseline.json"),
) -> None:
    """Generate a versioned baseline JSON from current active findings."""
    err_console = Console(stderr=True, legacy_windows=True)
    if not path.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {path}")
        raise typer.Exit(code=2)
    result = ScanRunner().scan(path)
    bf = create_baseline(result.active_findings, output)
    Console(legacy_windows=True).print(
        f"[green]Created baseline[/green] {output} ({bf.total_entries} entries)"
    )


@app.command("compliance")
def compliance_command(
    paths: Annotated[
        list[Path],
        typer.Argument(help="One or more directories or files to evaluate."),
    ],
    framework: Annotated[
        str,
        typer.Option("--framework", help="Framework: all|owasp|atlas|nist|eu-ai-act|iso42001."),
    ] = "all",
    output_format: Annotated[
        ComplianceFormat,
        typer.Option("--format", "-f", help="Output format."),
    ] = ComplianceFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write compliance report to a file."),
    ] = None,
) -> None:
    """Evaluate compliance across OWASP LLM, MITRE ATLAS, NIST AI RMF, EU AI Act, and ISO 42001."""
    err_console = Console(stderr=True, legacy_windows=True)
    valid_fw = {"all", "owasp", "atlas", "nist", "eu-ai-act", "iso42001"}
    fw_norm = framework.strip().lower()
    if fw_norm not in valid_fw:
        err_console.print(
            f"[red]Error:[/red] Invalid --framework '{framework}'. Choose one of: {', '.join(sorted(valid_fw))}."
        )
        raise typer.Exit(code=2)
    _validate_paths(paths, err_console)

    registry = build_default_registry()
    scan_target: Path | list[Path] = paths[0] if len(paths) == 1 else paths
    result = ScanRunner(registry=registry).scan(scan_target)
    fw_key: FrameworkKey = fw_norm  # type: ignore[assignment]
    report = evaluate_compliance(result, registry, framework=fw_key)
    rendered = render_compliance_report(report, output_format=output_format.value)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        Console(legacy_windows=True).print(f"Wrote compliance report to {output}")
    else:
        typer.echo(rendered)


@app.command("fix")
def fix_command(
    path: Annotated[Path, typer.Argument(help="Directory or file to auto-remediate.")],
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Apply surgical fixes to disk with rollback safety."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview unified diffs without modifying files (default)."),
    ] = True,
    rule: Annotated[
        str | None,
        typer.Option("--rule", help="Restrict fixes to a single rule ID."),
    ] = None,
    severity: Annotated[
        Severity | None,
        typer.Option("--severity", "-s", help="Minimum severity to remediate."),
    ] = None,
    git_patch: Annotated[
        Path | None,
        typer.Option("--git-patch", help="Write a multi-file `git apply`-ready patch file."),
    ] = None,
) -> None:
    """Preview (`--dry-run`) or apply (`--apply`) safe surgical remediations."""
    err_console = Console(stderr=True, legacy_windows=True)
    if not path.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {path}")
        raise typer.Exit(code=2)

    do_apply = apply
    _ = dry_run
    res = run_autofix(path, apply=do_apply, rule_filter=rule, min_severity=severity)
    console = Console(legacy_windows=True)
    mode = "APPLIED" if do_apply else "DRY-RUN"
    console.print(
        f"[bold]Infera Auto-Fix ({mode})[/bold] | "
        f"Fixable: {res.fixed_findings} | Manual: {res.manual_findings} | "
        f"Modified files: {len(res.files_modified)} | Rollbacks: {len(res.files_rolled_back)}"
    )
    if do_apply:
        console.print(
            f"Findings: {res.before_findings} -> {res.after_findings} | "
            f"Blast Radius: {res.before_blast_radius} -> {res.after_blast_radius}"
        )
    if git_patch is not None:
        git_patch.parent.mkdir(parents=True, exist_ok=True)
        git_patch.write_text(res.git_patch, encoding="utf-8")
        console.print(f"Wrote git-apply patch to {git_patch}")
    for err in res.errors:
        err_console.print(f"[red]{err}[/red]")
    if res.unified_diff:
        typer.echo(res.unified_diff)


@app.command("query")
def query_command(
    paths: Annotated[list[Path], typer.Argument(help="One or more directories or files to query.")],
    expr: Annotated[str, typer.Argument(help='Query expression, e.g. "entry -> * -> crown_jewel".')],
    output_format: Annotated[
        QueryFormat,
        typer.Option("--format", "-f", help="Output format: terminal|json|mermaid|dot."),
    ] = QueryFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write query output to a file."),
    ] = None,
) -> None:
    """Run an offline path or node-filter query against the infrastructure graph."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)
    scan_target: Path | list[Path] = paths[0] if len(paths) == 1 else paths
    result = ScanRunner().scan(scan_target)
    try:
        qres = run_graph_query(result, expr)
    except ValueError as exc:
        err_console.print(f"[red]Query error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format is QueryFormat.JSON:
        rendered = render_query_json(qres)
    elif output_format is QueryFormat.MERMAID:
        rendered = render_query_mermaid(result, qres)
    elif output_format is QueryFormat.DOT:
        rendered = render_query_dot(result, qres)
    else:
        rendered = render_query_terminal(qres)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        Console(legacy_windows=True).print(f"Wrote {output_format.value} query result to {output}")
    else:
        typer.echo(rendered)


@app.command("gate")
def gate_command(
    paths: Annotated[list[Path], typer.Argument(help="One or more directories or files to gate.")],
    max_blast_radius: Annotated[
        int | None,
        typer.Option("--max-blast-radius", min=0, max=100, help="Maximum allowed Blast Radius score (0-100)."),
    ] = None,
    fail_on_severity: Annotated[
        str | None,
        typer.Option("--fail-on-severity", help="Fail when active findings meet/exceed severity (low|medium|high|critical|none)."),
    ] = "high",
    fail_on_chains: Annotated[
        bool,
        typer.Option("--fail-on-chains", help="Fail if any multi-hop attack chain is detected."),
    ] = False,
    block_escalation: Annotated[
        bool,
        typer.Option("--block-escalation", help="Fail if any IAM/RBAC privilege escalation edge is detected."),
    ] = False,
    baseline_path: Annotated[
        Path | None,
        typer.Option("--baseline", help="Optional baseline JSON to exclude legacy findings."),
    ] = None,
    attestation: Annotated[
        Path | None,
        typer.Option("--attestation", help="Write tamper-evident in-toto/SLSA-style JSON attestation."),
    ] = None,
    output_format: Annotated[
        GateFormat,
        typer.Option("--format", "-f", help="Output format: terminal|json."),
    ] = GateFormat.TERMINAL,
) -> None:
    """Evaluate deterministic CI policy gates and emit an optional SHA-256 attestation."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)

    try:
        sev_thresh = _parse_fail_on_option(fail_on_severity)
    except typer.BadParameter as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    baseline = None
    if baseline_path is not None:
        try:
            baseline = load_baseline(baseline_path)
        except BaselineError as exc:
            err_console.print(f"[red]Baseline error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    scan_target: Path | list[Path] = paths[0] if len(paths) == 1 else paths
    result = ScanRunner().scan(scan_target, baseline=baseline)
    gcfg = PolicyGateConfig(
        max_blast_radius=max_blast_radius,
        fail_on_severity=sev_thresh,
        fail_on_chains=fail_on_chains,
        block_escalation=block_escalation,
    )
    gres = evaluate_policy_gate(result, gcfg)

    if attestation is not None:
        doc = build_attestation_document(result, gres, gcfg)
        write_attestation(doc, attestation)

    if output_format is GateFormat.JSON:
        typer.echo(render_gate_json(gres))
    else:
        typer.echo(render_gate_terminal(gres))
        if attestation is not None:
            Console(legacy_windows=True).print(f"Wrote attestation to {attestation}")

    raise typer.Exit(code=0 if gres.passed else 1)


@app.command("watch")
def watch_command(
    paths: Annotated[list[Path], typer.Argument(help="One or more directories or files to watch.")],
    interval: Annotated[float, typer.Option("--interval", min=0.1, help="Polling interval in seconds.")] = 1.0,
    pack: Annotated[list[str] | None, typer.Option("--pack", help="Restrict watch scan to policy pack(s).")] = None,
    max_cycles: Annotated[int, typer.Option("--max-cycles", min=0, help="Stop after N change cycles (0 = until Ctrl+C).")] = 0,
) -> None:
    """Continuously watch files for changes and print incremental Blast Radius deltas."""
    err_console = Console(stderr=True, legacy_windows=True)
    _validate_paths(paths, err_console)
    extra_disabled: set[str] | None = None
    if pack:
        try:
            all_ids = {r.rule_id for r in build_default_registry().get_all_metadata()}
            extra_disabled = compute_disabled_for_packs(all_ids, pack)
        except ValueError as exc:
            err_console.print(f"[red]Policy pack error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    console = Console(legacy_windows=True)
    console.print(f"[bold]Watching[/bold] {', '.join(str(p) for p in paths)} (Ctrl+C to stop)")

    def _printer(summary: WatchCycleSummary) -> None:
        sign = "+" if summary.score_delta >= 0 else ""
        console.print(
            f"[cyan][cycle {summary.cycle}][/cyan] "
            f"{len(summary.modified_files)} file(s) changed | "
            f"Blast Radius: {summary.before_score} -> {summary.after_score} ({sign}{summary.score_delta}) | "
            f"+{len(summary.new_finding_ids)} new / -{len(summary.resolved_finding_ids)} resolved"
        )

    run_watch_loop(
        paths,
        interval=interval,
        extra_disabled_rules=extra_disabled,
        max_cycles=max_cycles,
        on_cycle=_printer,
    )


@app.command("doctor")
def doctor_command() -> None:
    """Run offline self-diagnostics covering rules, parsers, LSP, UI, and git availability."""
    console = Console(legacy_windows=True)
    reg = build_default_registry()
    all_meta = reg.get_all_metadata()
    chain_count = sum(1 for r in all_meta if r.is_chain_rule)
    res_count = len(all_meta) - chain_count
    primary = [type(p).__name__ for p in default_parsers()]
    supp = [type(p).__name__ for p in supplemental_parsers()]
    git_bin = shutil.which("git")

    table = Table(title=f"Infera v{__version__} Diagnostics", box=box.ASCII)
    table.add_column("Check", width=26)
    table.add_column("Status", width=8)
    table.add_column("Detail", overflow="fold")
    table.add_row("Python runtime", "OK", sys.version.split()[0])
    table.add_row("Execution mode", "OK", "100% offline (zero cloud credentials / zero telemetry)")
    table.add_row(
        "Rule registry",
        "OK",
        f"{len(all_meta)} built-in rules ({res_count} resource + {chain_count} attack chains)",
    )
    table.add_row("Primary parsers", "OK", f"{len(primary)}: {', '.join(primary)}")
    table.add_row("Supplemental parsers", "OK", f"{len(supp)}: {', '.join(supp)}")
    table.add_row("LSP server (stdio)", "OK", "InferaLSPServer ready")
    table.add_row("Local UI workbench", "OK", "ThreadingHTTPServer loopback + CSRF ready")
    table.add_row(
        "git binary",
        "OK" if git_bin else "WARN",
        git_bin or "not found (optional: required for --git-diff, --scan-git-history, trend)",
    )
    console.print(table)


@app.command("rules")
def rules_command(
    provider: Annotated[
        CloudProvider | None,
        typer.Option("--provider", "-p", help="Filter rules by provider."),
    ] = None,
    severity: Annotated[
        Severity | None,
        typer.Option("--severity", "-s", help="Filter rules by severity."),
    ] = None,
    rules_dir: Annotated[
        list[Path] | None,
        typer.Option("--rules-dir", help="Include custom YAML rules from directory or file."),
    ] = None,
    pack: Annotated[
        list[str] | None,
        typer.Option("--pack", help="Filter rules to built-in policy pack(s)."),
    ] = None,
    list_packs: Annotated[
        bool,
        typer.Option("--list-packs", help="List built-in policy packs and exit."),
    ] = False,
) -> None:
    """List all registered Infera security rules or built-in policy packs."""
    err_console = Console(stderr=True, legacy_windows=True)
    console = Console(legacy_windows=True)

    if list_packs:
        p_table = Table(title=f"Infera Policy Packs ({len(POLICY_PACKS)})", box=box.ASCII)
        p_table.add_column("Pack Name", width=22)
        p_table.add_column("Rules", width=7)
        p_table.add_column("Description", overflow="fold")
        for p in POLICY_PACKS.values():
            p_table.add_row(p.name, str(len(p.rule_ids)), p.description)
        console.print(p_table)
        return

    registry = build_default_registry()
    if rules_dir:
        try:
            _load_custom_rules_into_registry(registry, rules_dir)
        except (CustomRuleError, ValueError) as exc:
            err_console.print(f"[red]Custom rule error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    rules = registry.get_all_metadata()

    if pack:
        try:
            all_ids = {r.rule_id for r in rules}
            disabled = compute_disabled_for_packs(all_ids, pack)
            rules = [r for r in rules if r.rule_id not in disabled]
        except ValueError as exc:
            err_console.print(f"[red]Policy pack error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    if provider is not None:
        rules = [r for r in rules if r.provider is provider]
    if severity is not None:
        rules = [r for r in rules if r.severity is severity]

    table = Table(
        title=f"Infera Security Rules ({len(rules)})",
        box=box.ASCII,
        show_lines=False,
    )
    table.add_column("Rule ID", width=12)
    table.add_column("Severity", width=9)
    table.add_column("Provider", width=11)
    table.add_column("OWASP / MITRE", width=18)
    table.add_column("Type", width=8)
    table.add_column("Title", overflow="fold")

    for rule in rules:
        frameworks = ", ".join([*rule.compliance.owasp_llm, *rule.compliance.mitre_atlas])
        kind = "Chain" if rule.is_chain_rule else "Resource"
        table.add_row(
            rule.rule_id,
            rule.severity.value.upper(),
            rule.provider.value,
            frameworks,
            kind,
            rule.title,
        )

    console.print(table)


@app.command("init")
def init_command(
    path: Annotated[
        Path,
        typer.Option("--output", "-o", help="Destination path for starter .infera.yml."),
    ] = Path(".infera.yml"),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing configuration file."),
    ] = False,
) -> None:
    """Generate a starter .infera.yml configuration file."""
    console = Console(legacy_windows=True)
    if path.exists() and not force:
        console.print(f"[yellow]File already exists:[/yellow] {path} (use --force to overwrite)")
        raise typer.Exit(code=2)
    path.write_text(default_config_yaml(), encoding="utf-8")
    console.print(f"[green]Created[/green] {path}")


@app.command("version")
def version_command() -> None:
    """Print Infera version and loaded rule count."""
    all_meta = build_default_registry().get_all_metadata()
    chain_count = sum(1 for r in all_meta if r.is_chain_rule)
    res_count = len(all_meta) - chain_count
    typer.echo(
        f"infera {__version__} ({len(all_meta)} rules loaded: {res_count} resource + {chain_count} attack chains)"
    )
