"""Deterministic finding fingerprinting and enterprise baseline management."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from infera import __version__
from infera.models.finding import Finding


class BaselineError(ValueError):
    """Raised when a baseline file cannot be read or fails validation."""


class BaselineEntry(BaseModel):
    """Single baselined finding descriptor."""

    fingerprint: str
    rule_id: str
    resource_address: str
    file_path: str


class BaselineFile(BaseModel):
    """Versioned baseline JSON persisted by `infera baseline create`."""

    schema_version: str = "1.0"
    infera_version: str = __version__
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    total_entries: int = 0
    fingerprints: list[str] = Field(default_factory=list)
    entries: list[BaselineEntry] = Field(default_factory=list)


def compute_finding_fingerprint(finding: Finding) -> str:
    """Compute a stable SHA-256 fingerprint resilient to harmless line-number shifts."""
    norm_path = finding.location.file_path.replace("\\", "/")
    raw = f"{finding.rule_id}|{norm_path}|{finding.resource_address}|{finding.resource_type}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def create_baseline(findings: list[Finding], output_path: Path) -> BaselineFile:
    """Create and write a versioned JSON baseline file from active findings."""
    seen: set[str] = set()
    entries: list[BaselineEntry] = []
    for f in findings:
        if f.suppressed:
            continue
        fp = f.fingerprint or compute_finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            BaselineEntry(
                fingerprint=fp,
                rule_id=f.rule_id,
                resource_address=f.resource_address,
                file_path=f.location.file_path.replace("\\", "/"),
            )
        )
    entries.sort(key=lambda e: (e.rule_id, e.file_path, e.resource_address))
    baseline = BaselineFile(
        total_entries=len(entries),
        fingerprints=[e.fingerprint for e in entries],
        entries=entries,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(baseline.model_dump(mode="json"), indent=2),
        encoding="utf-8",
    )
    return baseline


def load_baseline(baseline_path: Path) -> BaselineFile:
    """Load and validate an existing `.infera-baseline.json` file."""
    if not baseline_path.is_file():
        raise BaselineError(f"Baseline file not found: {baseline_path}")
    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
        return BaselineFile.model_validate(raw)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise BaselineError(f"Invalid baseline file {baseline_path}: {exc}") from exc


def apply_baseline(
    findings: list[Finding],
    baseline: BaselineFile,
) -> list[Finding]:
    """Mark findings whose stable fingerprint matches `baseline` as `baselined=True`."""
    known = set(baseline.fingerprints)
    updated: list[Finding] = []
    for f in findings:
        fp = f.fingerprint or compute_finding_fingerprint(f)
        if not f.suppressed and fp in known:
            updated.append(f.model_copy(update={"fingerprint": fp, "baselined": True}))
        else:
            updated.append(f.model_copy(update={"fingerprint": fp}))
    return updated
