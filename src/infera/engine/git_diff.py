"""Git-aware PR differential scanning helper."""

from __future__ import annotations

import subprocess
from pathlib import Path

from pydantic import BaseModel, Field

from infera.models.finding import Finding


class GitDiffError(RuntimeError):
    """Raised when `git diff` fails due to missing repo or invalid base ref."""


class GitDiffSummary(BaseModel):
    """Summary of PR differential findings and blast-radius delta."""

    base_ref: str
    changed_files: list[str] = Field(default_factory=list)
    touched_findings: int = 0
    touched_attack_chains: int = 0
    blast_radius_delta: int = 0


def get_git_changed_files(repo_root: Path, base_ref: str) -> list[str]:
    """Return normalized POSIX paths changed relative to `base_ref`."""
    if not repo_root.exists():
        raise GitDiffError(f"Repository path does not exist: {repo_root}")
    cwd = repo_root if repo_root.is_dir() else repo_root.parent
    try:
        proc = subprocess.run(
            ["git", "diff", "--name-only", base_ref],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise GitDiffError(f"Unable to execute git: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise GitDiffError(
            f"git diff --name-only {base_ref} failed (exit {proc.returncode}): {err}"
        )

    files = [
        line.strip().replace("\\", "/")
        for line in proc.stdout.splitlines()
        if line.strip()
    ]
    return sorted(set(files))


def filter_findings_to_changed_files(
    findings: list[Finding],
    changed_files: list[str],
) -> list[Finding]:
    """Keep findings whose file path or linked chain file touches a changed file."""
    changed_norm = {p.replace("\\", "/").lstrip("./") for p in changed_files}
    matched: list[Finding] = []
    for f in findings:
        fpath = f.location.file_path.replace("\\", "/").lstrip("./")
        if fpath in changed_norm or any(
            cf.endswith(f"/{fpath}") or fpath.endswith(f"/{cf}") for cf in changed_norm
        ):
            matched.append(f)
    return matched
