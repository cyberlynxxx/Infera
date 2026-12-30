"""Content-addressed SHA-256 incremental parse cache with atomic writes."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Any

from infera import __version__
from infera.engine.suppressions import InlineIgnoreDirective
from infera.models.resource import ResourceNode

DEFAULT_CACHE_DIR_NAME = ".infera-cache"
CACHE_FILENAME = "v5.json"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest for a file without loading giant files whole."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class ParseCache:
    """Thread-safe JSON parse cache keyed by normalized path, SHA-256 digest, and version."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        self.cache_file = cache_dir / CACHE_FILENAME
        self._lock = threading.Lock()
        self._dirty = False
        self._entries: dict[str, dict[str, Any]] = {}
        self.hits = 0
        self.misses = 0
        self._load()

    def _load(self) -> None:
        if not self.cache_file.is_file():
            return
        try:
            payload = json.loads(self.cache_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._entries = {}
            return
        if not isinstance(payload, dict) or payload.get("infera_version") != __version__:
            self._entries = {}
            return
        entries = payload.get("entries")
        if isinstance(entries, dict):
            self._entries = entries

    def get(
        self,
        cache_key: str,
        digest: str,
    ) -> tuple[bool, list[ResourceNode], list[InlineIgnoreDirective]] | None:
        with self._lock:
            entry = self._entries.get(cache_key)
            if not isinstance(entry, dict):
                self.misses += 1
                return None
            if entry.get("sha256") != digest or entry.get("infera_version") != __version__:
                self.misses += 1
                return None
            try:
                nodes = [ResourceNode.model_validate(n) for n in entry.get("nodes", [])]
                directives = [
                    InlineIgnoreDirective(
                        file_path=str(d["file_path"]),
                        line=int(d["line"]),
                        rule_id=str(d["rule_id"]),
                        reason=str(d["reason"]) if d.get("reason") is not None else None,
                    )
                    for d in entry.get("directives", [])
                ]
                matched = bool(entry.get("matched", False))
            except Exception:
                self.misses += 1
                return None
            self.hits += 1
            return (matched, nodes, directives)

    def put(
        self,
        cache_key: str,
        digest: str,
        matched: bool,
        nodes: list[ResourceNode],
        directives: list[InlineIgnoreDirective],
    ) -> None:
        with self._lock:
            self._entries[cache_key] = {
                "sha256": digest,
                "infera_version": __version__,
                "matched": matched,
                "nodes": [n.model_dump(mode="json") for n in nodes],
                "directives": [asdict(d) for d in directives],
            }
            self._dirty = True

    def save(self) -> None:
        """Atomically persist updated cache entries via tempfile + os.replace."""
        with self._lock:
            if not self._dirty:
                return
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "infera_version": __version__,
                "entries": self._entries,
            }
            encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=".infera-cache-",
                suffix=".tmp",
                dir=str(self.cache_dir),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(encoded)
                os.replace(tmp_name, self.cache_file)
                self._dirty = False
            except OSError:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name)
                raise
