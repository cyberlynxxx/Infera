"""Rustc-grade code-context snippet extraction and confidence calibration."""

from __future__ import annotations

from pathlib import Path

from infera.models.finding import CodeSnippet, Confidence, Finding

_HIGH_CONF_PREFIXES = (
    "INF-SEC-",
    "INF-KST-",
    "INF-XFL-",
    "INF-IAM-",
    "INF-STF-",
    "INF-CHN-",
)
_LOW_CONF_RULES = frozenset({"INF-FIN-003", "INF-MLO-004", "INF-SUP-004"})


def calibrate_confidence(finding: Finding) -> Confidence:
    """Assign deterministic confidence based on rule evidence specificity."""
    if finding.taint_trace:
        return Confidence.HIGH
    if finding.rule_id in _LOW_CONF_RULES:
        return Confidence.LOW
    if finding.rule_id.startswith(_HIGH_CONF_PREFIXES):
        return Confidence.HIGH
    if finding.severity.value == "critical":
        return Confidence.HIGH
    return Confidence.MEDIUM


def _extract_snippet(
    file_path: Path,
    rel_display: str,
    target_line: int,
    *,
    context_lines: int = 1,
) -> CodeSnippet | None:
    if not file_path.is_file() or target_line < 1:
        return None
    try:
        all_lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    if not all_lines:
        return None
    hl = min(target_line, len(all_lines))
    start = max(1, hl - context_lines)
    end = min(len(all_lines), hl + context_lines)
    excerpt = [(ln, all_lines[ln - 1][:160]) for ln in range(start, end + 1)]
    hl_text = all_lines[hl - 1][:160]
    stripped = hl_text.lstrip()
    col_start = (len(hl_text) - len(stripped)) + 1 if stripped else 1
    col_end = max(col_start, len(hl_text.rstrip()))
    return CodeSnippet(
        file_path=rel_display,
        start_line=start,
        highlight_line=hl,
        highlight_col_start=col_start,
        highlight_col_end=col_end,
        lines=excerpt,
    )


def enrich_findings_with_diagnostics(
    findings: list[Finding],
    root_dir: Path,
    *,
    extra_roots: dict[str, Path] | None = None,
) -> list[Finding]:
    """Attach calibrated confidence and 3-line CodeSnippet to every finding."""
    cache: dict[str, list[str]] = {}
    out: list[Finding] = []
    for f in findings:
        conf = calibrate_confidence(f)
        rel = f.location.file_path.replace("\\", "/")
        candidate = root_dir / rel
        if not candidate.is_file() and extra_roots and "/" in rel:
            prefix, rest = rel.split("/", 1)
            if prefix in extra_roots:
                candidate = extra_roots[prefix] / rest
        if not candidate.is_file() and Path(rel).is_file():
            candidate = Path(rel)

        snippet: CodeSnippet | None = None
        key = str(candidate)
        if key not in cache:
            if candidate.is_file():
                try:
                    cache[key] = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    cache[key] = []
            else:
                cache[key] = []
        file_lines = cache[key]
        if file_lines:
            hl = max(1, min(f.location.start_line, len(file_lines)))
            start = max(1, hl - 1)
            end = min(len(file_lines), hl + 1)
            hl_text = file_lines[hl - 1][:160]
            stripped = hl_text.lstrip()
            col_start = (len(hl_text) - len(stripped)) + 1 if stripped else 1
            col_end = max(col_start, len(hl_text.rstrip()))
            snippet = CodeSnippet(
                file_path=rel,
                start_line=start,
                highlight_line=hl,
                highlight_col_start=col_start,
                highlight_col_end=col_end,
                lines=[(ln, file_lines[ln - 1][:160]) for ln in range(start, end + 1)],
            )
        out.append(f.model_copy(update={"confidence": conf, "code_snippet": snippet}))
    return out
