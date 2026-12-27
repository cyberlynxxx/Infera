"""Inline comment and `.infera.yml` suppression engine with expiry enforcement."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from infera.config import InferaConfig
from infera.models.finding import Finding

_INLINE_IGNORE_PATTERN = re.compile(
    r"#\s*infera:ignore\s+(INF-[A-Z]{3}-\d{3})(?:\s+reason=\"([^\"]*)\"|\s+reason='([^']*)'|\s+reason=([^\s#]+))?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class InlineIgnoreDirective:
    """Parsed `# infera:ignore` directive attached to a source line."""

    file_path: str
    line: int
    rule_id: str
    reason: str | None


@dataclass
class SuppressionOutcome:
    """Updated findings list plus governance warnings emitted during suppression."""

    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    invalid_inline_directives: list[InlineIgnoreDirective] = field(default_factory=list)


def scan_inline_ignores(file_path: Path, rel_path: str) -> list[InlineIgnoreDirective]:
    """Extract `# infera:ignore` directives from a source file."""
    directives: list[InlineIgnoreDirective] = []
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return directives

    for idx, line_text in enumerate(lines, start=1):
        match = _INLINE_IGNORE_PATTERN.search(line_text)
        if match is None:
            continue
        rule_id = match.group(1).upper()
        raw_reason = match.group(2) or match.group(3) or match.group(4)
        reason = raw_reason.strip() if raw_reason is not None else None
        if reason == "":
            reason = None
        directives.append(
            InlineIgnoreDirective(
                file_path=rel_path,
                line=idx,
                rule_id=rule_id,
                reason=reason,
            )
        )
    return directives


def _match_path_pattern(file_path: str, pattern: str) -> bool:
    norm_path = file_path.replace("\\", "/")
    norm_pat = pattern.replace("\\", "/")
    if norm_path == norm_pat:
        return True
    if fnmatch.fnmatch(norm_path, norm_pat):
        return True
    return norm_pat.startswith("**/") and fnmatch.fnmatch(norm_path, norm_pat[3:])


def apply_suppressions(
    findings: list[Finding],
    config: InferaConfig,
    inline_directives: list[InlineIgnoreDirective],
    *,
    today: date | None = None,
) -> SuppressionOutcome:
    """Apply inline and `.infera.yml` suppressions with expiry and strict-reason checks."""
    current_date = today or date.today()
    outcome = SuppressionOutcome()

    # Track invalid inline directives missing a reason.
    valid_inline: list[InlineIgnoreDirective] = []
    for directive in inline_directives:
        if directive.reason is None:
            outcome.invalid_inline_directives.append(directive)
            msg = (
                f"Invalid inline suppression at {directive.file_path}:{directive.line} "
                f"for {directive.rule_id}: missing required reason=\"...\""
            )
            if config.strict_suppressions:
                outcome.warnings.append(f"{msg} (ignored in strict mode).")
                continue
            outcome.warnings.append(msg)
        valid_inline.append(directive)

    # Warn about expired config suppressions up front once per entry.
    expired_indices: set[int] = set()
    for idx, entry in enumerate(config.suppressions):
        if entry.expires is not None and entry.expires < current_date:
            expired_indices.add(idx)
            target_desc = entry.resource or entry.path or "*"
            outcome.warnings.append(
                f"Expired suppression for {entry.rule_id} ({target_desc}) expired on "
                f"{entry.expires.isoformat()}; finding re-activated."
            )

    for finding in findings:
        updated = finding

        # 1. Check inline `# infera:ignore` on resource start_line or preceding line.
        for directive in valid_inline:
            if (
                directive.file_path == finding.location.file_path
                and directive.rule_id == finding.rule_id
                and directive.line in {finding.location.start_line, finding.location.start_line - 1}
            ):
                updated = finding.model_copy(
                    update={
                        "suppressed": True,
                        "suppression_reason": directive.reason or "inline ignore (no reason)",
                    }
                )
                break

        # 2. Check `.infera.yml` suppressions if not already suppressed.
        if not updated.suppressed:
            for idx, entry in enumerate(config.suppressions):
                if idx in expired_indices:
                    continue
                if entry.rule_id.upper() != finding.rule_id.upper():
                    continue
                path_ok = entry.path is None or _match_path_pattern(
                    finding.location.file_path, entry.path
                )
                res_ok = (
                    entry.resource is None
                    or entry.resource == finding.resource_address
                    or entry.resource == finding.resource_id
                )
                if path_ok and res_ok:
                    updated = finding.model_copy(
                        update={
                            "suppressed": True,
                            "suppression_reason": entry.reason,
                        }
                    )
                    break

        outcome.findings.append(updated)

    return outcome
