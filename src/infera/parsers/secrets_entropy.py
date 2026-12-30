"""Deterministic Shannon-entropy and provider-prefixed secret scanner + git history scan."""

from __future__ import annotations

import math
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_SKIP_DIR_PARTS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"})
_SCAN_SUFFIXES = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".mjs",
        ".tf",
        ".tfvars",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".sh",
        ".md",
        ".txt",
    }
)

_PROVIDER_PREFIX_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI Project Key (sk-proj-)", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b")),
    ("OpenAI API Key (sk-)", re.compile(r"\bsk-(?!ant-|proj-|test-)[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API Key (sk-ant-)", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("Pinecone API Key (pcsk_)", re.compile(r"\bpcsk_[A-Za-z0-9_-]{20,}\b")),
    ("HuggingFace Token (hf_)", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Google/Gemini API Key (AIza)", re.compile(r"\bAIza[0-9A-Za-z_-]{24,}\b")),
    ("AWS Access Key (AKIA)", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token (ghp_)", re.compile(r"\bghp_[A-Za-z0-9]{24,}\b")),
    ("GitLab Token (glpat-)", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Slack Bot Token (xoxb-)", re.compile(r"\bxoxb-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{20,}\b")),
    ("Private PEM Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_.-]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|AUTH_KEY|PRIVATE_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Za-z0-9_.-]*)\s*[:=]\s*['"]?([A-Za-z0-9+/=._-]{20,})['"]?"""
)

_PLACEHOLDER_MARKERS = (
    "example",
    "your_key",
    "your-key",
    "your_",
    "your-",
    "changeme",
    "placeholder",
    "dummy",
    "xxxx",
    "for-tests",
    "for_tests",
    "fake-for-",
    "not-a-secret",
    "00000000",
    "1234567890",
    "replace_me",
)

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits/char) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = float(len(value))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder_or_ref(val: str) -> bool:
    low = val.strip().lower()
    if not low:
        return True
    if any(tok in low for tok in ("${", "$env:", "os.environ", "os.getenv", "process.env", "secrets.", "arn:aws:", "http://", "https://", "sha256:")):
        return True
    if any(m in low for m in _PLACEHOLDER_MARKERS):
        return True
    return bool(_HEX_SHA_RE.match(val) or _UUID_RE.match(val))


def _has_mixed_char_classes(val: str) -> bool:
    classes = 0
    if any(c.islower() for c in val):
        classes += 1
    if any(c.isupper() for c in val):
        classes += 1
    if any(c.isdigit() for c in val):
        classes += 1
    return classes >= 3


def detect_secret_in_line(line: str) -> dict[str, Any] | None:
    """Return secret finding metadata for a single line, or None if clean."""
    stripped = line.strip()
    if not stripped or (stripped.startswith(("#", "//")) and "BEGIN " not in stripped):
        return None
    if "infera:ignore" in stripped:
        return None

    for label, pat in _PROVIDER_PREFIX_PATTERNS:
        m = pat.search(line)
        if m is None:
            continue
        raw = m.group(0)
        if label != "Private PEM Key" and _is_placeholder_or_ref(raw):
            continue
        preview = "PRIVATE_KEY" if label == "Private PEM Key" else f"{raw[:6]}..."
        return {
            "kind": label,
            "preview": preview,
            "entropy": round(shannon_entropy(raw), 2),
        }

    am = _ASSIGN_RE.search(line)
    if am is not None:
        key_name, val = am.group(1), am.group(2)
        if _is_placeholder_or_ref(val):
            return None
        ent = shannon_entropy(val)
        if ent >= 3.8 and _has_mixed_char_classes(val):
            return {
                "kind": f"High-entropy credential in {key_name}",
                "preview": f"{val[:6]}...",
                "entropy": round(ent, 2),
            }
    return None


def _is_env_file(name: str) -> bool:
    low = name.lower()
    return low == ".env" or low.startswith(".env.")


class SecretsEntropyParser(BaseParser):
    """Supplemental parser detecting provider-prefixed and high-entropy credentials."""

    def can_parse(self, path: Path) -> bool:
        if any(part in _SKIP_DIR_PARTS for part in path.parts):
            return False
        return _is_env_file(path.name) or path.suffix.lower() in _SCAN_SUFFIXES

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        if not path.is_file():
            return []
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        nodes: list[ResourceNode] = []
        seen_keys: set[tuple[int, str]] = set()

        for idx, line in enumerate(text.splitlines(), start=1):
            hit = detect_secret_in_line(line)
            if hit is None:
                continue
            dedup_key = (idx, str(hit["preview"]))
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            addr = f"secret_leak.{path.stem}_{idx}"
            nodes.append(
                ResourceNode(
                    id=f"{scope}::{addr}",
                    address=addr,
                    resource_type="secret_leak",
                    name=f"{path.name}:{idx}",
                    provider=CloudProvider.MULTI,
                    source=ResourceSource.SECRETS_ENTROPY,
                    attributes={
                        **hit,
                        "source_kind": "working_tree",
                        "line": idx,
                    },
                    location=FileLocation(file_path=rel_path, start_line=idx, end_line=idx),
                    metadata={"scope": scope},
                )
            )
        return nodes


def scan_git_history_secrets(repo_dir: Path, commits: int = 20) -> list[ResourceNode]:
    """Read-only scan of the last N git commits for leaked AI/cloud credentials."""
    if commits <= 0:
        return []
    target = repo_dir if repo_dir.is_dir() else repo_dir.parent
    try:
        proc = subprocess.run(
            ["git", "-C", str(target), "log", "-p", f"-n{commits}", "--no-color", "--pretty=format:COMMIT:%h"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []

    nodes: list[ResourceNode] = []
    cur_commit = ""
    cur_file = ""
    seen: set[tuple[str, str]] = set()

    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT:"):
            cur_commit = line[7:].strip()
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip().replace("\\", "/")
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        added = line[1:]
        hit = detect_secret_in_line(added)
        if hit is None:
            continue
        key = (cur_file or "git", str(hit["preview"]))
        if key in seen:
            continue
        seen.add(key)
        fpath = cur_file or f"git:{cur_commit}"
        scope = make_scope(fpath) if "/" in fpath else "."
        addr = f"secret_leak.git_{cur_commit}_{len(nodes) + 1}"
        nodes.append(
            ResourceNode(
                id=f"{scope}::{addr}",
                address=addr,
                resource_type="secret_leak",
                name=f"git@{cur_commit}:{Path(fpath).name}",
                provider=CloudProvider.MULTI,
                source=ResourceSource.SECRETS_ENTROPY,
                attributes={
                    **hit,
                    "source_kind": "git_history",
                    "commit": cur_commit,
                    "original_file": fpath,
                },
                location=FileLocation(file_path=fpath, start_line=1, end_line=1),
                metadata={"scope": scope, "commit": cur_commit},
            )
        )
    return nodes
