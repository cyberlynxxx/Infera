"""Tests for offline single-file HTML attack-graph and unified diff reporters."""

from __future__ import annotations

import re
from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.reporters import render_diff_report, render_html_report


def test_html_report_is_self_contained_and_interactive(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "aws_vulnerable.tf")
    html_out = render_html_report(result)

    assert "<!DOCTYPE html>" in html_out
    assert '<svg id="attack-graph"' in html_out
    assert "GRAPH_NODES" in html_out
    assert "GRAPH_EDGES" in html_out
    assert "CHOKEPOINTS" in html_out
    assert "COMPLIANCE" in html_out
    assert "INF-CHN-001" in html_out

    # Apple HIG design system: dark default + light toggle persisted in localStorage + print styles.
    assert 'data-theme="dark"' in html_out
    assert 'html[data-theme="light"]' in html_out
    assert "localStorage" in html_out
    assert "infera-theme" in html_out
    assert "@media print" in html_out
    assert "segmented" in html_out

    # 3-lane swimlane layout, cubic Bezier edges, deep-zoom/pan controls, and inspector drawer.
    assert "Entry Points" in html_out
    assert "Pivots & Chokepoints" in html_out
    assert "Crown Jewels" in html_out
    assert "C ${cx1} ${cy1}" in html_out
    assert 'id="attack-graph" width="100%" height="100%"' in html_out
    assert "viewBox=" not in html_out.split('id="attack-graph"')[1].split(">")[0]
    assert "MAX_ZOOM = 12.0" in html_out
    assert "g-zoom-in" in html_out
    assert "g-zoom-out" in html_out
    assert "g-zoom-pct" in html_out
    assert "g-zoom-100" in html_out
    assert "g-focus-top" in html_out
    assert "g-fit" in html_out
    assert "Focused Chain" in html_out
    assert "node-inspector" in html_out

    # Chokepoint ROI table, Compliance matrix, AI-BOM tab, Narratives, What-If simulation.
    assert "chokepoint-tbody" in html_out
    assert "comp-tbody" in html_out
    assert "bom-tbody" in html_out
    assert "AI-BOM" in html_out
    assert "NARRATIVES" in html_out
    assert "Simulate Fix" in html_out
    assert "Auto-Fixable" in html_out
    assert "EXPOSURE INDEX" in html_out
    assert "Exploitable in Chain" in html_out
    assert "Taint Flow Trace" in html_out
    assert "Copy PR Comment" in html_out

    # No legacy template tells (dark-blue #1e293b cards, thick left-accent border stripes).
    assert "#1e293b" not in html_out.lower()
    assert "border-left: 4px" not in html_out.lower()

    # Guarantee zero external CDN script/link/stylesheet loads.
    assert not re.search(r'<script[^>]+src=["\']https?://', html_out, re.IGNORECASE)
    assert not re.search(r'<link[^>]+href=["\']https?://', html_out, re.IGNORECASE)
    assert "@import url(" not in html_out.lower()


def test_diff_report_emits_valid_unified_diff(fixtures_dir: Path) -> None:
    result = ScanRunner().scan(fixtures_dir / "azure_vulnerable.tf")
    diff_out = render_diff_report(result)

    assert "--- a/azure_vulnerable.tf" in diff_out
    assert "+++ b/azure_vulnerable.tf" in diff_out
    assert "public_network_access_enabled = false" in diff_out
    assert "local_auth_enabled = false" in diff_out
    assert "outbound_network_access_restricted = true" in diff_out
    assert "# Manual Remediation Guidance" in diff_out
