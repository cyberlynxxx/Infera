"""Tests for offline graph query engine and Mermaid/DOT exporters."""

from __future__ import annotations

from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.graph.query import render_query_dot, render_query_mermaid, run_graph_query
from infera.reporters import render_dot_diagram, render_html_report, render_mermaid_diagram


def test_graph_query_paths_and_filters(fixtures_dir: Path) -> None:
    res = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")

    p_res = run_graph_query(res, "entry -> * -> crown_jewel")
    assert p_res.mode == "paths"
    assert len(p_res.matched_paths) >= 1

    f_res = run_graph_query(res, 'role == "chokepoint"')
    assert f_res.mode == "nodes"
    assert len(f_res.matched_nodes) >= 1

    t_res = run_graph_query(res, 'provider == "aws" and role == "crown_jewel"')
    assert len(t_res.matched_nodes) >= 1

    mmd = render_query_mermaid(res, p_res)
    assert mmd.startswith("flowchart LR")
    dot = render_query_dot(res, p_res)
    assert "digraph infera" in dot


def test_mermaid_dot_and_html_copy_mermaid(fixtures_dir: Path) -> None:
    res = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    mmd = render_mermaid_diagram(res)
    assert "flowchart LR" in mmd
    assert "-->|" in mmd

    dot = render_dot_diagram(res)
    assert dot.startswith("digraph infera")
    assert "->" in dot

    html_doc = render_html_report(res)
    assert "g-copy-mermaid" in html_doc
    assert "Copy Mermaid" in html_doc
    assert "MERMAID_GRAPH" in html_doc
