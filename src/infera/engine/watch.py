"""Pure-stdlib incremental file watcher (`infera watch`)."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, Field

from infera.engine.runner import _DEFAULT_IGNORE_DIRS, ScanResult, ScanRunner


class WatchCycleSummary(BaseModel):
    """Delta reported when watched files change and trigger an incremental rescan."""

    cycle: int
    modified_files: list[str] = Field(default_factory=list)
    before_score: int
    after_score: int
    score_delta: int
    new_finding_ids: list[str] = Field(default_factory=list)
    resolved_finding_ids: list[str] = Field(default_factory=list)


def snapshot_files(targets: list[Path]) -> dict[str, tuple[int, int]]:
    """Capture `{abs_posix_path: (mtime_ns, size)}` across target paths."""
    snap: dict[str, tuple[int, int]] = {}
    for target in targets:
        if target.is_file():
            try:
                st = target.stat()
                snap[target.resolve().as_posix()] = (st.st_mtime_ns, st.st_size)
            except OSError:
                continue
            continue
        if not target.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(str(target)):
            dirnames[:] = sorted(d for d in dirnames if d not in _DEFAULT_IGNORE_DIRS)
            for fname in filenames:
                fp = Path(dirpath) / fname
                try:
                    st = fp.stat()
                    snap[fp.resolve().as_posix()] = (st.st_mtime_ns, st.st_size)
                except OSError:
                    continue
    return snap


def detect_modified_files(
    before: dict[str, tuple[int, int]],
    after: dict[str, tuple[int, int]],
) -> list[str]:
    """Return sorted list of added, modified, or removed file paths."""
    changed: list[str] = []
    all_keys = set(before) | set(after)
    for k in sorted(all_keys):
        if before.get(k) != after.get(k):
            changed.append(k)
    return changed


def run_watch_loop(
    targets: list[Path],
    *,
    interval: float = 1.0,
    extra_disabled_rules: set[str] | None = None,
    max_cycles: int = 0,
    on_cycle: Callable[[WatchCycleSummary], None] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[WatchCycleSummary]:
    """Watch target paths for mtime/size changes and rescan incrementally.

    Set `max_cycles > 0` for bounded deterministic execution in tests or scripts.
    """
    runner = ScanRunner()
    scan_arg: Path | list[Path] = targets[0] if len(targets) == 1 else targets
    prev_result: ScanResult = runner.scan(scan_arg, extra_disabled_rules=extra_disabled_rules)
    prev_snap = snapshot_files(targets)
    prev_fps = {f.fingerprint: f.rule_id for f in prev_result.active_findings if f.fingerprint}

    summaries: list[WatchCycleSummary] = []
    cycles = 0

    try:
        while max_cycles == 0 or cycles < max_cycles:
            sleep_fn(max(0.05, interval))
            cur_snap = snapshot_files(targets)
            changed = detect_modified_files(prev_snap, cur_snap)
            if not changed:
                continue
            cycles += 1
            cur_result = runner.scan(scan_arg, extra_disabled_rules=extra_disabled_rules)
            cur_fps = {f.fingerprint: f.rule_id for f in cur_result.active_findings if f.fingerprint}
            added = sorted(cur_fps[k] for k in set(cur_fps) - set(prev_fps))
            resolved = sorted(prev_fps[k] for k in set(prev_fps) - set(cur_fps))
            summary = WatchCycleSummary(
                cycle=cycles,
                modified_files=changed,
                before_score=prev_result.blast_radius.score,
                after_score=cur_result.blast_radius.score,
                score_delta=cur_result.blast_radius.score - prev_result.blast_radius.score,
                new_finding_ids=added,
                resolved_finding_ids=resolved,
            )
            summaries.append(summary)
            if on_cycle is not None:
                on_cycle(summary)
            prev_snap = cur_snap
            prev_result = cur_result
            prev_fps = cur_fps
    except KeyboardInterrupt:
        pass
    return summaries
