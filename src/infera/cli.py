"""Typer CLI entrypoint for `infera`."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.table import Table

from infera import __version__
from infera.compliance import FrameworkKey, evaluate_compliance, render_compliance_report
from infera.config import ConfigError, default_config_yaml, load_config
from infera.engine.autofix import run_autofix
from infera.engine.baseline import BaselineError, create_baseline, load_baseline
from infera.engine.git_diff import GitDiffError, get_git_changed_files
from infera.engine.runner import ScanRunner
from infera.models.finding import Severity
from infera.models.resource import CloudProvider
from infera.reporters import (
    render_diff_report,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
    render_terminal_report,
)
from infera.rules import RuleRegistry, build_default_registry
from infera.rules.custom_loader import CustomRuleError, load_custom_rules_from_dir

app = typer.Typer(
    name="infera",
    help="Offline deterministic static security platform for Cloud, IaC & AI infrastructure.",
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


class ComplianceFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"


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
            registry.register_rule(meta, evaluator)


@app.command("scan")
def scan_command(
    path: Annotated[
        Path,
        typer.Argument(help="Directory or single file to scan offline."),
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
    chokepoints: Annotated[
        bool,
        typer.Option("--chokepoints/--no-chokepoints", help="Show Chokepoint remediation ROI table."),
    ] = True,
    workers: Annotated[
        int,
        typer.Option("--workers", min=1, max=16, help="Concurrent parser worker threads."),
    ] = 1,
    include_chains: Annotated[
        bool,
        typer.Option("--include-chains/--no-chains", help="Enable cross-resource attack chain analysis."),
    ] = True,
) -> None:
    """Scan infrastructure configs for AI/LLM security vulnerabilities and attack chains."""
    err_console = Console(stderr=True, legacy_windows=True)

    if not path.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {path}")
        raise typer.Exit(code=2)

    try:
        cfg = load_config(config_path=config_path, start_dir=path)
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
            changed_files = get_git_changed_files(path, git_diff)
        except GitDiffError as exc:
            err_console.print(f"[red]Git diff error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    registry = build_default_registry()
    all_rule_dirs: list[Path] = []
    base_dir = path if path.is_dir() else path.parent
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

    runner = ScanRunner(registry=registry)
    result = runner.scan(
        path,
        config=cfg,
        extra_excludes=exclude or [],
        min_severity=severity,
        include_chains=include_chains,
        var_files=var_file or None,
        helm_values=values or None,
        baseline=baseline,
        git_diff_base=git_diff,
        git_changed_files=changed_files,
        workers=workers,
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
    else:
        if output is None:
            console = Console(legacy_windows=True)
            render_terminal_report(result, console=console, show_chokepoints=chokepoints)
            rendered = ""
        else:
            rendered = render_terminal_report(result, show_chokepoints=chokepoints)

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
    path: Annotated[Path, typer.Argument(help="Directory or file to evaluate.")],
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
    """Evaluate Cloud & AI compliance across OWASP LLM, MITRE ATLAS, NIST AI RMF, EU AI Act, and ISO 42001."""
    err_console = Console(stderr=True, legacy_windows=True)
    valid_fw = {"all", "owasp", "atlas", "nist", "eu-ai-act", "iso42001"}
    fw_norm = framework.strip().lower()
    if fw_norm not in valid_fw:
        err_console.print(
            f"[red]Error:[/red] Invalid --framework '{framework}'. Choose one of: {', '.join(sorted(valid_fw))}."
        )
        raise typer.Exit(code=2)
    if not path.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {path}")
        raise typer.Exit(code=2)

    registry = build_default_registry()
    result = ScanRunner(registry=registry).scan(path)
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
    for err in res.errors:
        err_console.print(f"[red]{err}[/red]")
    if res.unified_diff:
        typer.echo(res.unified_diff)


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
) -> None:
    """List all registered Infera security rules."""
    err_console = Console(stderr=True, legacy_windows=True)
    registry = build_default_registry()
    if rules_dir:
        try:
            _load_custom_rules_into_registry(registry, rules_dir)
        except (CustomRuleError, ValueError) as exc:
            err_console.print(f"[red]Custom rule error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    rules = registry.get_all_metadata()

    if provider is not None:
        rules = [r for r in rules if r.provider is provider]
    if severity is not None:
        rules = [r for r in rules if r.severity is severity]

    console = Console(legacy_windows=True)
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
    rule_count = len(build_default_registry().get_all_metadata())
    typer.echo(f"infera {__version__} ({rule_count} rules loaded)")
