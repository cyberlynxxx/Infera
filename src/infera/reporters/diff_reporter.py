"""Unified diff remediation patch reporter (`git apply` compatible)."""

from __future__ import annotations

import difflib
import re
from pathlib import Path

from infera.engine.runner import ScanResult
from infera.models.finding import Finding

# Safe single-attribute patch specs: (rule_id -> (attr_regex, replacement_line, insert_line)).
_TF_SINGLE_ATTR_FIXES: dict[str, tuple[str, str, str]] = {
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
}

_YAML_SINGLE_ATTR_FIXES: dict[str, tuple[str, str]] = {
    "INF-K8S-001": (
        r'^(\s*type:\s*)(?:LoadBalancer|NodePort)\s*$',
        r'\1ClusterIP',
    ),
    "INF-K8S-002": (
        r'^(\s*(?:privileged|hostNetwork):\s*)true\s*$',
        r'\1false',
    ),
}


def _apply_finding_to_lines(lines: list[str], finding: Finding) -> bool:
    """Apply a single safe attribute fix inside the finding's line span."""
    start_idx = max(0, finding.location.start_line - 1)
    end_idx = min(len(lines), max(finding.location.end_line, start_idx + 1))

    tf_fix = _TF_SINGLE_ATTR_FIXES.get(finding.rule_id)
    if tf_fix is not None and finding.location.file_path.endswith(".tf"):
        pat_str, _repl_line, insert_line = tf_fix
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
        # Attribute omitted: insert right after the block opening line.
        if start_idx < len(lines) and "{" in lines[start_idx]:
            if finding.rule_id == "INF-GCP-001" and finding.resource_type == "google_workbench_instance":
                return False
            lines.insert(start_idx + 1, insert_line)
            return True
        return False

    yaml_fix = _YAML_SINGLE_ATTR_FIXES.get(finding.rule_id)
    if yaml_fix is not None and finding.location.file_path.endswith((".yaml", ".yml")):
        pat_str, repl = yaml_fix
        pat = re.compile(pat_str)
        changed = False
        for idx in range(start_idx, end_idx):
            updated, count = pat.subn(repl, lines[idx])
            if count > 0 and updated != lines[idx]:
                lines[idx] = updated
                changed = True
        return changed

    return False


def render_diff_report(result: ScanResult) -> str:
    """Render deterministic unified diffs for safe single-attribute remediations."""
    root = Path(result.root_dir) if result.root_dir else None
    by_file: dict[str, list[Finding]] = {}
    manual_guidance: list[Finding] = []

    for finding in result.active_findings:
        if finding.rule_id in _TF_SINGLE_ATTR_FIXES or finding.rule_id in _YAML_SINGLE_ATTR_FIXES:
            by_file.setdefault(finding.location.file_path, []).append(finding)
        else:
            manual_guidance.append(finding)

    chunks: list[str] = []
    if root is not None:
        for rel_path in sorted(by_file):
            abs_path = root / rel_path
            if not abs_path.is_file():
                manual_guidance.extend(by_file[rel_path])
                continue
            original_lines = abs_path.read_text(encoding="utf-8").splitlines()
            modified_lines = list(original_lines)

            # Sort bottom-to-top so line insertions do not shift earlier findings.
            file_findings = sorted(
                by_file[rel_path],
                key=lambda f: (-f.location.start_line, f.rule_id),
            )
            any_applied = False
            for finding in file_findings:
                if _apply_finding_to_lines(modified_lines, finding):
                    any_applied = True
                else:
                    manual_guidance.append(finding)

            if any_applied and modified_lines != original_lines:
                diff = difflib.unified_diff(
                    original_lines,
                    modified_lines,
                    fromfile=f"a/{rel_path}",
                    tofile=f"b/{rel_path}",
                    lineterm="",
                )
                chunks.append("\n".join(diff))

    if manual_guidance:
        chunks.append("# Manual Remediation Guidance (multi-block or cross-resource fixes)")
        seen: set[tuple[str, str]] = set()
        for f in manual_guidance:
            key = (f.rule_id, f.resource_address)
            if key in seen:
                continue
            seen.add(key)
            chunks.append(
                f"# - [{f.severity.value.upper()}] {f.rule_id} at "
                f"{f.location.file_path}:{f.location.start_line} ({f.resource_address}): {f.title}"
            )

    if not chunks:
        return "# No remediations required.\n"
    return "\n\n".join(chunks) + "\n"
