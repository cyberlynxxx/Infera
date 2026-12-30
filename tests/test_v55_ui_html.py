"""Tests for v5.5.1 offline HTML Platform UI, Cmd+K palette, minimap, syntax highlighter, and optimal sim API."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import threading
import urllib.request
from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.reporters.html_reporter import render_html_report
from infera.ui.server import create_workbench_server


def test_html_v55_features_zero_cdn_and_valid_js() -> None:
    examples = Path(__file__).resolve().parent.parent / "examples"
    res = ScanRunner().scan(examples / "vulnerable_aws_rag")
    html_doc = render_html_report(res)

    assert "cmdk-modal" in html_doc
    assert "cmdk-trigger" in html_doc
    assert "opt-curve-svg" in html_doc
    assert "btn-sim-opt3" in html_doc
    assert "graph-minimap" in html_doc
    assert "graph-search" in html_doc
    assert "sim-delta-banner" in html_doc
    assert "comp-heatmap-strip" in html_doc
    assert "highlightCode(" in html_doc
    assert not re.search(r"<(?:script[^>]+src|link[^>]+href)=[\"']https?://", html_doc, re.I)
    assert "@import url(" not in html_doc.lower()

    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_doc, re.S | re.I)
    assert scripts
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
        tf.write(scripts[-1])
        js_path = Path(tf.name)
    try:
        proc = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr
    finally:
        js_path.unlink(missing_ok=True)


def test_workbench_simulate_optimal_api() -> None:
    examples = Path(__file__).resolve().parent.parent / "examples"
    server = create_workbench_server([examples / "vulnerable_aws_rag"], host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/simulate",
            data=json.dumps({"optimal": 2}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Infera-Token": server.csrf_token},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["chains_broken"] >= 1
    finally:
        server.shutdown()
        server.server_close()
