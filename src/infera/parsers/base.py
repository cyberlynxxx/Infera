"""Abstract parser interface and accurate source line-number resolvers."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import yaml

from infera.models.resource import ResourceNode


class BaseParser(ABC):
    """Contract implemented by every structured infrastructure parser."""

    @abstractmethod
    def can_parse(self, path: Path) -> bool:
        """Return True if this parser handles the given file path."""

    @abstractmethod
    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        """Parse a file into normalized ResourceNode instances."""


def to_posix_relpath(path: Path, root_dir: Path | None = None) -> str:
    """Convert a file path to a normalized POSIX relative path string."""
    resolved = path.resolve()
    if root_dir is not None:
        base = root_dir.resolve()
        if base.is_file():
            base = base.parent
        try:
            return resolved.relative_to(base).as_posix()
        except ValueError:
            pass
    return resolved.as_posix()


def make_scope(rel_path: str) -> str:
    """Return the logical directory scope for a POSIX relative file path."""
    if "/" not in rel_path:
        return "."
    return rel_path.rsplit("/", 1)[0] or "."


def resolve_hcl_block_lines(
    source: str,
    block_kind: str,
    block_type: str,
    block_name: str,
) -> tuple[int, int]:
    """Find 1-indexed (start_line, end_line) for an HCL block using brace tracking.

    Handles single-line comments (#, //), block comments (/* ... */), quoted strings
    with escapes, and heredocs (<<EOF / <<-EOF).
    """
    pattern = re.compile(
        rf"^[ \t]*{re.escape(block_kind)}\s+"
        rf"(?:\"{re.escape(block_type)}\"|{re.escape(block_type)})\s+"
        rf"(?:\"{re.escape(block_name)}\"|{re.escape(block_name)})\s*\{{",
        re.MULTILINE,
    )
    match = pattern.search(source)
    if match is None:
        return (1, 1)

    start_pos = match.start()
    brace_pos = match.end() - 1
    start_line = source.count("\n", 0, start_pos) + 1

    depth = 0
    i = brace_pos
    n = len(source)
    in_string = False
    in_line_comment = False
    in_block_comment = False
    heredoc_marker: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if heredoc_marker is not None:
            line_end = source.find("\n", i)
            if line_end == -1:
                line = source[i:]
                i = n
            else:
                line = source[i:line_end]
                i = line_end + 1
            if line.strip() == heredoc_marker:
                heredoc_marker = None
            continue

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == "#" or (ch == "/" and nxt == "/"):
            in_line_comment = True
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "<" and nxt == "<":
            hd_match = re.match(r"<<-?\s*([A-Za-z_][A-Za-z0-9_-]*)", source[i:])
            if hd_match is not None:
                newline_idx = source.find("\n", i)
                heredoc_marker = hd_match.group(1)
                i = n if newline_idx == -1 else newline_idx + 1
                continue
        if ch == '"':
            in_string = True
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end_line = source.count("\n", 0, i) + 1
                return (start_line, max(start_line, end_line))
        i += 1

    total_lines = max(start_line, source.count("\n") + 1)
    return (start_line, total_lines)


def _node_line_map(node: yaml.Node) -> dict[str, int]:
    """Extract 1-indexed line numbers for top-level keys of a mapping node."""
    lines: dict[str, int] = {}
    if isinstance(node, yaml.MappingNode):
        for key_node, _val_node in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                lines[str(key_node.value)] = key_node.start_mark.line + 1
    return lines


def load_yaml_documents_with_lines(
    text: str,
) -> list[tuple[Any, int, int, dict[str, int]]]:
    """Load all YAML documents along with exact start/end lines and key line maps.

    Returns a list of tuples:
        (parsed_document, start_line, end_line, section_key_lines)
    where `section_key_lines` maps `"services.<name>"` -> 1-indexed line for Docker
    Compose files as well as top-level keys.
    """
    results: list[tuple[Any, int, int, dict[str, int]]] = []
    loader = yaml.SafeLoader(text)
    try:
        while loader.check_node():
            node = loader.get_node()
            if node is None:
                continue
            start_line = node.start_mark.line + 1
            end_line = max(start_line, node.end_mark.line)
            if node.end_mark.column > 0:
                end_line = max(start_line, node.end_mark.line + 1)

            key_lines = _node_line_map(node)
            if isinstance(node, yaml.MappingNode):
                for key_node, val_node in node.value:
                    if (
                        isinstance(key_node, yaml.ScalarNode)
                        and str(key_node.value) == "services"
                        and isinstance(val_node, yaml.MappingNode)
                    ):
                        for svc_key, svc_val in val_node.value:
                            if isinstance(svc_key, yaml.ScalarNode):
                                svc_name = str(svc_key.value)
                                key_lines[f"services.{svc_name}"] = (
                                    svc_key.start_mark.line + 1
                                )
                                svc_end = max(
                                    svc_key.start_mark.line + 1,
                                    svc_val.end_mark.line + (
                                        1 if svc_val.end_mark.column > 0 else 0
                                    ),
                                )
                                key_lines[f"services.{svc_name}.__end__"] = svc_end

            doc = loader.construct_document(node)
            results.append((doc, start_line, end_line, key_lines))
    finally:
        loader.dispose()
    return results
