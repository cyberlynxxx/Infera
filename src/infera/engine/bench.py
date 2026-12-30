"""Built-in cold vs warm-cache performance benchmark (`infera bench`)."""

from __future__ import annotations

import io
import json
import math
import tempfile
import time
import tracemalloc
from pathlib import Path

from pydantic import BaseModel
from rich import box
from rich.console import Console
from rich.table import Table

from infera.engine.runner import ScanRunner


class BenchmarkResult(BaseModel):
    """Summary metrics from cold vs warm-cache benchmark runs."""

    target_path: str
    runs: int
    workers: int
    scanned_files: int
    resource_count: int
    edge_count: int
    cold_ms: float
    warm_min_ms: float
    warm_p50_ms: float
    warm_p95_ms: float
    speedup_x: float
    files_per_sec_cold: float
    files_per_sec_warm: float
    resources_per_sec_warm: float
    peak_memory_mib: float


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct * len(ordered)) - 1))
    return ordered[idx]


def run_benchmark(
    targets: list[Path],
    *,
    runs: int = 5,
    workers: int = 1,
) -> BenchmarkResult:
    """Execute 1 cold scan + `runs` warm cached scans and measure latency & memory."""
    runner = ScanRunner()
    scan_target: Path | list[Path] = targets[0] if len(targets) == 1 else targets

    tracemalloc.start()
    try:
        # Cold uncached run
        t0 = time.perf_counter()
        cold_res = runner.scan(scan_target, use_cache=False, workers=workers)
        cold_ms = (time.perf_counter() - t0) * 1000.0

        warm_times: list[float] = []
        with tempfile.TemporaryDirectory(prefix="infera-bench-") as tmp_dir:
            cache_dir = Path(tmp_dir)
            # Prime cache once
            runner.scan(scan_target, use_cache=True, cache_dir=cache_dir, workers=workers)
            for _ in range(max(1, runs)):
                wt0 = time.perf_counter()
                runner.scan(scan_target, use_cache=True, cache_dir=cache_dir, workers=workers)
                warm_times.append((time.perf_counter() - wt0) * 1000.0)

        _cur_mem, peak_mem = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    warm_min = min(warm_times)
    warm_p50 = _percentile(warm_times, 0.50)
    warm_p95 = _percentile(warm_times, 0.95)
    speedup = round(cold_ms / warm_p50, 2) if warm_p50 > 0 else 1.0
    cold_fps = round(cold_res.scanned_files / (cold_ms / 1000.0), 1) if cold_ms > 0 else 0.0
    warm_fps = round(cold_res.scanned_files / (warm_p50 / 1000.0), 1) if warm_p50 > 0 else 0.0
    warm_rps = round(cold_res.resource_count / (warm_p50 / 1000.0), 1) if warm_p50 > 0 else 0.0

    return BenchmarkResult(
        target_path=cold_res.target_path,
        runs=max(1, runs),
        workers=workers,
        scanned_files=cold_res.scanned_files,
        resource_count=cold_res.resource_count,
        edge_count=cold_res.edge_count,
        cold_ms=round(cold_ms, 1),
        warm_min_ms=round(warm_min, 1),
        warm_p50_ms=round(warm_p50, 1),
        warm_p95_ms=round(warm_p95, 1),
        speedup_x=speedup,
        files_per_sec_cold=cold_fps,
        files_per_sec_warm=warm_fps,
        resources_per_sec_warm=warm_rps,
        peak_memory_mib=round(peak_mem / (1024.0 * 1024.0), 2),
    )


def render_benchmark_terminal(bm: BenchmarkResult) -> str:
    """Render benchmark metrics as a crisp Rich ASCII table."""
    buf = io.StringIO()
    console = Console(file=buf, width=100, legacy_windows=True)
    table = Table(title=f"Infera Performance Benchmark ({bm.target_path})", box=box.ASCII)
    table.add_column("Metric", width=28)
    table.add_column("Value", width=28)
    table.add_row("Scanned files / resources", f"{bm.scanned_files} files / {bm.resource_count} resources")
    table.add_row("Graph edges", str(bm.edge_count))
    table.add_row("Workers / Warm runs", f"{bm.workers} / {bm.runs}")
    table.add_row("Cold scan (no cache)", f"{bm.cold_ms:.1f} ms ({bm.files_per_sec_cold:.1f} files/sec)")
    table.add_row("Warm cache (min / p50 / p95)", f"{bm.warm_min_ms:.1f} / {bm.warm_p50_ms:.1f} / {bm.warm_p95_ms:.1f} ms")
    table.add_row("Warm throughput", f"{bm.files_per_sec_warm:.1f} files/sec | {bm.resources_per_sec_warm:.1f} res/sec")
    table.add_row("Cache speedup (cold / p50)", f"{bm.speedup_x:.2f}x")
    table.add_row("Peak memory (tracemalloc)", f"{bm.peak_memory_mib:.2f} MiB")
    console.print(table)
    return buf.getvalue()


def render_benchmark_json(bm: BenchmarkResult) -> str:
    return json.dumps(bm.model_dump(mode="json"), indent=2)
