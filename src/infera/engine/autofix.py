"""Safe surgical auto-remediation engine with re-parse verification and rollback."""

from __future__ import annotations

import difflib
import re
from pathlib import Path

from pydantic import BaseModel, Field

from infera.config import InferaConfig
from infera.engine.runner import ScanRunner
from infera.models.finding import Finding, Severity
from infera.parsers import default_parsers

_TF_FIX_SPECS: dict[str, tuple[str, str, str]] = {
    "INF-AWS-001": (
        r'^(\s*direct_internet_access\s*=\s*).*$',
        '  direct_internet_access = "Disabled"',
        '  direct_internet_access = "Disabled"',
    ),
    "INF-AWS-002": (
        r'^(\s*root_access\s*=\s*).*$',
        '  root_access = "Disabled"',
        '  root_access = "Disabled"',
    ),
    "INF-GCP-001": (
        r'^(\s*disable_public_ip\s*=\s*).*$',
        '    disable_public_ip = true',
        '  disable_public_ip = true',
    ),
    "INF-GCP-004": (
        r'^(\s*uniform_bucket_level_access\s*=\s*).*$',
        '  uniform_bucket_level_access = true',
        '  uniform_bucket_level_access = true',
    ),
    "INF-AZR-001": (
        r'^(\s*public_network_access_enabled\s*=\s*).*$',
        '  public_network_access_enabled = false',
        '  public_network_access_enabled = false',
    ),
    "INF-AZR-002": (
        r'^(\s*local_auth_enabled\s*=\s*).*$',
        '  local_auth_enabled = false',
        '  local_auth_enabled = false',
    ),
    "INF-AZR-005": (
        r'^(\s*outbound_network_access_restricted\s*=\s*).*$',
        '  outbound_network_access_restricted = true',
        '  outbound_network_access_restricted = true',
    ),
    "INF-STF-002": (
        r'^(\s*encrypt\s*=\s*).*$',
        '    encrypt = true',
        '    encrypt = true',
    ),
}

_YAML_FIX_SPECS: dict[str, list[tuple[str, str]]] = {
    "INF-K8S-001": [(r'^(\s*type:\s*)(?:LoadBalancer|NodePort)\s*$', r'\1ClusterIP')],
    "INF-K8S-002": [(r'^(\s*(?:privileged|hostNetwork):\s*)true\s*$', r'\1false')],
    "INF-VDB-001": [(r'^(\s*AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED:\s*)"?true"?\s*$', r'\1"false"')],
    "INF-MLO-002": [
        (r'^(\s*-\s*)"?--trust-remote-code"?\s*$', ""),
        (r'^(\s*value:\s*)"?true"?\s*$', r'\1"false"'),
    ],
}


class AutoFixResult(BaseModel):
    """Summary of a dry-run or applied auto-remediation execution."""

    applied: bool
    files_modified: list[str] = Field(default_factory=list)
    files_rolled_back: list[str] = Field(default_factory=list)
    fixed_findings: int = 0
    manual_findings: int = 0
    before_findings: int = 0
    after_findings: int = 0
    before_blast_radius: int = 0
    after_blast_radius: int = 0
    unified_diff: str = ""
    git_patch: str = ""
    errors: list[str] = Field(default_factory=list)


_CODE_FIX_RULE_IDS: frozenset[str] = frozenset({"INF-APP-001", "INF-APP-006", "INF-DCK-001"})


def _patch_python_or_dockerfile(lines: list[str], finding: Finding) -> bool:
    start_idx = max(0, finding.location.start_line - 1)
    fpath = finding.location.file_path.lower()

    if finding.rule_id == "INF-APP-001" and fpath.endswith(".py") and start_idx < len(lines):
        line = lines[start_idx]
        if "torch.load(" in line and "weights_only" not in line and ")" in line:
            updated = re.sub(r"(torch\.load\([^)]*)\)", r"\1, weights_only=True)", line, count=1)
            if updated != line:
                lines[start_idx] = updated
                return True
        return False

    if finding.rule_id == "INF-APP-006" and fpath.endswith(".py") and start_idx < len(lines):
        line = lines[start_idx]
        if "verify=False" in line:
            lines[start_idx] = line.replace("verify=False", "verify=True")
            return True
        return False

    if finding.rule_id == "INF-DCK-001" and ("dockerfile" in fpath):
        if any(re.match(r"^\s*USER\s+(?!root\b|0\b)\S+", ln, re.I) for ln in lines):
            return False
        insert_at = len(lines)
        for i in range(len(lines) - 1, -1, -1):
            if re.match(r"^\s*(?:CMD|ENTRYPOINT)\b", lines[i], re.I):
                insert_at = i
                break
        lines.insert(insert_at, "USER 10001")
        return True

    return False


def _patch_lines(lines: list[str], finding: Finding) -> bool:
    if finding.rule_id in _CODE_FIX_RULE_IDS and _patch_python_or_dockerfile(lines, finding):
        return True
    start_idx = max(0, finding.location.start_line - 1)
    end_idx = min(len(lines), max(finding.location.end_line, start_idx + 1))

    tf_spec = _TF_FIX_SPECS.get(finding.rule_id)
    if tf_spec is not None and finding.location.file_path.endswith(".tf"):
        pat_str, _repl_line, insert_line = tf_spec
        pat = re.compile(pat_str)
        for idx in range(start_idx, end_idx):
            match = pat.match(lines[idx])
            if match is not None:
                indent_prefix = match.group(1)
                new_val = insert_line.split("=", 1)[1].strip()
                candidate = f"{indent_prefix}{new_val}"
                if lines[idx] != candidate:
                    lines[idx] = candidate
                    return True
                return False
        if start_idx < len(lines) and "{" in lines[start_idx]:
            if finding.rule_id == "INF-GCP-001" and finding.resource_type == "google_workbench_instance":
                return False
            if finding.rule_id == "INF-STF-002" and "s3" not in finding.resource_address.lower():
                return False
            lines.insert(start_idx + 1, insert_line)
            return True
        return False

    yaml_specs = _YAML_FIX_SPECS.get(finding.rule_id)
    if yaml_specs is not None and finding.location.file_path.endswith((".yaml", ".yml")):
        changed = False
        idx = start_idx
        while idx < min(len(lines), end_idx):
            if finding.rule_id == "INF-MLO-002":
                if "--trust-remote-code" in lines[idx]:
                    lines.pop(idx)
                    end_idx -= 1
                    changed = True
                    continue
                if "trust_remote_code=true" in lines[idx].lower():
                    updated = re.sub(
                        r"trust_remote_code\s*=\s*true",
                        "trust_remote_code=false",
                        lines[idx],
                        flags=re.IGNORECASE,
                    )
                    if updated != lines[idx]:
                        lines[idx] = updated
                        changed = True
                idx += 1
                continue
            for pat_str, repl in yaml_specs:
                updated, count = re.subn(pat_str, repl, lines[idx])
                if count > 0 and updated != lines[idx]:
                    lines[idx] = updated
                    changed = True
            idx += 1
        return changed

    return False


def _validate_reparsable(file_path: Path, root_dir: Path) -> tuple[bool, str]:
    for parser in default_parsers():
        if parser.can_parse(file_path):
            try:
                parser.parse(file_path, root_dir=root_dir)
                return (True, "")
            except Exception as exc:
                return (False, str(exc))
    return (True, "")


def run_autofix(
    target: Path,
    *,
    apply: bool = False,
    rule_filter: str | None = None,
    min_severity: Severity | None = None,
    config: InferaConfig | None = None,
) -> AutoFixResult:
    """Preview (`dry-run`) or apply surgical remediations with re-parse rollback safety."""
    runner = ScanRunner()
    before = runner.scan(target, config=config, min_severity=min_severity)
    root = Path(before.root_dir) if before.root_dir else (target if target.is_dir() else target.parent)

    candidates = [
        f
        for f in before.active_findings
        if not f.baselined and (rule_filter is None or f.rule_id.upper() == rule_filter.upper())
    ]

    by_file: dict[str, list[Finding]] = {}
    manual_count = 0
    for f in candidates:
        if f.rule_id in _TF_FIX_SPECS or f.rule_id in _YAML_FIX_SPECS or f.rule_id in _CODE_FIX_RULE_IDS:
            by_file.setdefault(f.location.file_path, []).append(f)
        else:
            manual_count += 1

    diff_chunks: list[str] = []
    git_patch_chunks: list[str] = []
    files_modified: list[str] = []
    files_rolled_back: list[str] = []
    errors: list[str] = []
    fixed_count = 0

    for rel_path in sorted(by_file):
        abs_path = root / rel_path
        if not abs_path.is_file():
            manual_count += len(by_file[rel_path])
            continue
        original_text = abs_path.read_text(encoding="utf-8")
        original_lines = original_text.splitlines()
        modified_lines = list(original_lines)
        applied_here = 0

        for finding in sorted(
            by_file[rel_path],
            key=lambda x: (-x.location.start_line, x.rule_id),
        ):
            # Guard S3 backend rule so non-S3 backends are marked manual.
            if finding.rule_id == "INF-STF-002" and "s3" not in finding.resource_address.lower():
                manual_count += 1
                continue
            if _patch_lines(modified_lines, finding):
                applied_here += 1
            else:
                manual_count += 1

        if applied_here == 0 or modified_lines == original_lines:
            continue

        diff = "\n".join(
            difflib.unified_diff(
                original_lines,
                modified_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                lineterm="",
            )
        )
        diff_chunks.append(diff)
        git_patch_chunks.append(f"diff --git a/{rel_path} b/{rel_path}\n{diff}")

        if apply:
            newline_end = "\n" if original_text.endswith("\n") else ""
            abs_path.write_text("\n".join(modified_lines) + newline_end, encoding="utf-8")
            ok, err = _validate_reparsable(abs_path, root)
            if not ok:
                abs_path.write_text(original_text, encoding="utf-8")
                files_rolled_back.append(rel_path)
                errors.append(f"Rolled back {rel_path} after re-parse failure: {err}")
                continue
            files_modified.append(rel_path)
        fixed_count += applied_here

    after_findings = len(before.active_findings)
    after_blast = before.blast_radius.score
    if apply and files_modified:
        after = runner.scan(target, config=config, min_severity=min_severity)
        after_findings = len(after.active_findings)
        after_blast = after.blast_radius.score

    return AutoFixResult(
        applied=apply,
        files_modified=files_modified,
        files_rolled_back=files_rolled_back,
        fixed_findings=fixed_count,
        manual_findings=manual_count,
        before_findings=len(before.active_findings),
        after_findings=after_findings,
        before_blast_radius=before.blast_radius.score,
        after_blast_radius=after_blast,
        unified_diff="\n\n".join(diff_chunks) + ("\n" if diff_chunks else ""),
        git_patch="\n\n".join(git_patch_chunks) + ("\n" if git_patch_chunks else ""),
        errors=errors,
    )
