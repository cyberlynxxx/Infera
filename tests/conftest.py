"""Shared pytest fixtures for Infera test suites."""

from __future__ import annotations

from pathlib import Path

import pytest

from infera.engine.runner import ScanResult, ScanRunner
from infera.graph.builder import GraphBuilder
from infera.models.graph import InfrastructureGraph
from infera.parsers import default_parsers

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


def parse_fixture_path(path: Path) -> InfrastructureGraph:
    """Parse a single fixture file or directory into an InfrastructureGraph."""
    parsers = default_parsers()
    root = path if path.is_dir() else path.parent
    files = sorted(path.rglob("*")) if path.is_dir() else [path]
    nodes = []
    for file_path in files:
        if not file_path.is_file():
            continue
        for parser in parsers:
            if parser.can_parse(file_path):
                nodes.extend(parser.parse(file_path, root_dir=root))
                break
    return GraphBuilder().build(nodes)


def scan_path(path: Path, *, include_chains: bool = True) -> ScanResult:
    """Execute a full offline scan on a fixture file or directory."""
    return ScanRunner().scan(path, include_chains=include_chains)


def finding_ids(result: ScanResult) -> set[str]:
    """Return active (unsuppressed) rule IDs from a ScanResult."""
    return {f.rule_id for f in result.findings if not f.suppressed}
