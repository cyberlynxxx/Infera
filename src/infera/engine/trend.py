"""Scan comparator (`diff-scans`) and historical git risk trend engine (`trend`)."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from infera.engine.runner import ScanRunner
from infera.models.finding import Severity


class ScanDiffResult(BaseModel):
    """Structured delta between two JSON scan reports."""

    old_path: str
    new_path: str
    old_score: int
    new_score: int
    score_delta: int
    old_grade: str
    new_grade: str
    new_findings: list[dict[str, Any]] = Field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = Field(default_factory=list)
    new_chains: list[dict[str, Any]] = Field(default_factory=list)
    broken_chains: list[dict[str, Any]] = Field(default_factory=list)
    unchanged_count: int = 0


class TrendPoint(BaseModel):
    """Risk snapshot for a single git commit."""

    commit: str
    subject: str
    date: str
    blast_radius_score: int
    grade: str
    active_findings: int
    critical: int
    high: int
    attack_chains: int


def _finding_key(item: dict[str, Any]) -> str:
    fp = str(item.get("fingerprint", "")).strip()
    if fp:
        return fp
    loc = item.get("location", {})
    fpath = str(loc.get("file_path", "")) if isinstance(loc, dict) else ""
    return f"{item.get('rule_id', '')}|{fpath}|{item.get('resource_address', '')}"


def compare_scans(old_json_path: Path, new_json_path: Path) -> ScanDiffResult:
    """Compare two `infera scan --format json` outputs by stable fingerprint."""
    old_data = json.loads(old_json_path.read_text(encoding="utf-8"))
    new_data = json.loads(new_json_path.read_text(encoding="utf-8"))

    old_sum = old_data.get("summary", {})
    new_sum = new_data.get("summary", {})
    old_score = int(old_sum.get("blast_radius_score", 0))
    new_score = int(new_sum.get("blast_radius_score", 0))
    old_grade = str(old_sum.get("blast_radius_grade", "A"))
    new_grade = str(new_sum.get("blast_radius_grade", "A"))

    old_map = {_finding_key(f): f for f in old_data.get("findings", []) if isinstance(f, dict)}
    new_map = {_finding_key(f): f for f in new_data.get("findings", []) if isinstance(f, dict)}

    added = [new_map[k] for k in sorted(set(new_map) - set(old_map))]
    resolved = [old_map[k] for k in sorted(set(old_map) - set(new_map))]
    unchanged = len(set(old_map) & set(new_map))

    new_chains = [f for f in added if str(f.get("rule_id", "")).startswith("INF-CHN-")]
    broken_chains = [f for f in resolved if str(f.get("rule_id", "")).startswith("INF-CHN-")]

    return ScanDiffResult(
        old_path=old_json_path.as_posix(),
        new_path=new_json_path.as_posix(),
        old_score=old_score,
        new_score=new_score,
        score_delta=new_score - old_score,
        old_grade=old_grade,
        new_grade=new_grade,
        new_findings=added,
        resolved_findings=resolved,
        new_chains=new_chains,
        broken_chains=broken_chains,
        unchanged_count=unchanged,
    )


def render_scan_diff_terminal(diff: ScanDiffResult) -> str:
    """Render a concise terminal diff between two scans."""
    buf = io.StringIO()
    console = Console(file=buf, width=112, legacy_windows=True)
    sign = "+" if diff.score_delta >= 0 else ""
    console.print(
        Panel(
            f"[bold]Infera Scan Comparison[/bold]\n"
            f"Blast Radius: {diff.old_score}/100 ({diff.old_grade}) -> "
            f"{diff.new_score}/100 ({diff.new_grade}) [{sign}{diff.score_delta}]\n"
            f"New: {len(diff.new_findings)} | Resolved: {len(diff.resolved_findings)} | "
            f"Unchanged: {diff.unchanged_count} | "
            f"Chains: +{len(diff.new_chains)} / -{len(diff.broken_chains)}",
            border_style="blue",
            box=box.ASCII,
        )
    )
    if diff.new_findings:
        t = Table(title="New Findings", box=box.ASCII)
        t.add_column("Severity", width=9)
        t.add_column("Rule ID", width=12)
        t.add_column("Resource", overflow="fold")
        for f in diff.new_findings[:15]:
            t.add_row(str(f.get("severity", "")).upper(), str(f.get("rule_id", "")), str(f.get("resource_address", "")))
        console.print(t)
    return buf.getvalue()


def render_scan_diff_json(diff: ScanDiffResult) -> str:
    return json.dumps(diff.model_dump(mode="json"), indent=2)


def compute_git_trend(target: Path, *, commits: int = 5) -> list[TrendPoint]:
    """Scan up to `commits` recent git revisions safely using `git archive` in a temp dir."""
    repo_dir = target if target.is_dir() else target.parent
    try:
        log_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "log", f"-n{commits}", "--pretty=format:%h\t%cs\t%s"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        log_proc = None

    runner = ScanRunner()
    if log_proc is None or log_proc.returncode != 0 or not log_proc.stdout.strip():
        cur = runner.scan(target)
        return [
            TrendPoint(
                commit="working-tree",
                subject="current directory snapshot",
                date="now",
                blast_radius_score=cur.blast_radius.score,
                grade=cur.blast_radius.grade,
                active_findings=len(cur.active_findings),
                critical=sum(1 for f in cur.active_findings if f.severity is Severity.CRITICAL),
                high=sum(1 for f in cur.active_findings if f.severity is Severity.HIGH),
                attack_chains=len(cur.attack_chain_findings),
            )
        ]

    # Resolve git top-level so we can extract the requested subpath accurately.
    top_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    git_root = Path(top_proc.stdout.strip()) if top_proc.returncode == 0 else repo_dir
    try:
        rel_sub = target.resolve().relative_to(git_root.resolve()).as_posix()
    except ValueError:
        rel_sub = "."

    points: list[TrendPoint] = []
    for line in log_proc.stdout.splitlines():
        parts = line.split("\t", 2)
        if len(parts) < 3:
            continue
        sha, commit_date, subject = parts[0], parts[1], parts[2]
        with tempfile.TemporaryDirectory() as tmp:
            archive_args = ["git", "-C", str(git_root), "archive", "--format=tar", sha]
            if rel_sub and rel_sub != ".":
                archive_args.append(rel_sub)
            arch = subprocess.run(archive_args, capture_output=True, check=False)
            if arch.returncode != 0 or not arch.stdout:
                continue
            with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode="r:") as tf:
                tf.extractall(tmp, filter="data")
            scan_dir = Path(tmp) / rel_sub if rel_sub and rel_sub != "." else Path(tmp)
            if not scan_dir.exists():
                continue
            res = runner.scan(scan_dir)
            points.append(
                TrendPoint(
                    commit=sha,
                    subject=subject[:48],
                    date=commit_date,
                    blast_radius_score=res.blast_radius.score,
                    grade=res.blast_radius.grade,
                    active_findings=len(res.active_findings),
                    critical=sum(1 for f in res.active_findings if f.severity is Severity.CRITICAL),
                    high=sum(1 for f in res.active_findings if f.severity is Severity.HIGH),
                    attack_chains=len(res.attack_chain_findings),
                )
            )
    return points


def render_trend_terminal(points: list[TrendPoint]) -> str:
    buf = io.StringIO()
    console = Console(file=buf, width=112, legacy_windows=True)
    table = Table(title="Infera Blast Radius Risk Trend", box=box.ASCII)
    table.add_column("Commit", width=13)
    table.add_column("Date", width=11)
    table.add_column("Score", width=12)
    table.add_column("Active", width=7)
    table.add_column("Crit/High", width=10)
    table.add_column("Chains", width=7)
    table.add_column("Subject", overflow="fold")
    for p in points:
        table.add_row(
            p.commit,
            p.date,
            f"{p.blast_radius_score}/100 ({p.grade})",
            str(p.active_findings),
            f"{p.critical}/{p.high}",
            str(p.attack_chains),
            p.subject,
        )
    console.print(table)
    return buf.getvalue()


def render_trend_json(points: list[TrendPoint]) -> str:
    return json.dumps([p.model_dump(mode="json") for p in points], indent=2)
