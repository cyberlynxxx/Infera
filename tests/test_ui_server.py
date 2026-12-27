"""Tests for the localhost interactive workbench server (`infera ui`)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from infera.ui.server import create_workbench_server


def test_ui_server_refuses_non_loopback_without_allow_remote(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        create_workbench_server([tmp_path], host="0.0.0.0", port=0, allow_remote=False)


def test_ui_server_endpoints_csrf_simulate_and_fix(tmp_path: Path) -> None:
    tf_file = tmp_path / "nb.tf"
    tf_file.write_text(
        '''
resource "aws_sagemaker_notebook_instance" "nb" {
  name                   = "ui-nb"
  role_arn               = aws_iam_role.r.arn
  instance_type          = "ml.t3.medium"
  direct_internet_access = "Enabled"
  root_access            = "Enabled"
}

resource "aws_iam_role" "r" {
  name = "sagemaker-ui-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "sagemaker.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.r.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }]
  })
}

resource "aws_s3_bucket" "rag" {
  bucket = "ui-rag-bucket"
}
'''.lstrip(),
        encoding="utf-8",
    )

    server = create_workbench_server([tmp_path], host="127.0.0.1", port=0)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # GET / serves workbench HTML with CSRF token and 5 tabs
        html_doc = urllib.request.urlopen(f"{base}/").read().decode("utf-8")
        assert "AI-BOM" in html_doc
        assert server.csrf_token in html_doc

        # GET /api/report returns JSON model
        report = json.loads(urllib.request.urlopen(f"{base}/api/report").read().decode("utf-8"))
        assert report["ai_bom"]["specVersion"] == "1.6"
        assert report["blast_radius"]["score"] > 0

        # GET /api/vex and /api/pr-comment succeed
        vex = json.loads(urllib.request.urlopen(f"{base}/api/vex").read().decode("utf-8"))
        assert vex["specVersion"] == "1.6"
        assert len(vex["vulnerabilities"]) > 0
        pr_json = json.loads(urllib.request.urlopen(f"{base}/api/pr-comment").read().decode("utf-8"))
        assert "## Infera Security Review" in pr_json["markdown"]

        # POST without CSRF token must return 403
        bad_req = urllib.request.Request(
            f"{base}/api/rescan",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_req)
        assert exc_info.value.code == 403

        # POST /api/simulate with CSRF token succeeds
        sim_req = urllib.request.Request(
            f"{base}/api/simulate",
            data=json.dumps({"top": 1}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Infera-Token": server.csrf_token},
            method="POST",
        )
        sim_data = json.loads(urllib.request.urlopen(sim_req).read().decode("utf-8"))
        assert sim_data["chains_broken"] >= 1

        # POST /api/fix/preview returns unified diff
        prev_req = urllib.request.Request(
            f"{base}/api/fix/preview",
            data=json.dumps({"rule_id": "INF-AWS-001"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Infera-Token": server.csrf_token},
            method="POST",
        )
        prev_data = json.loads(urllib.request.urlopen(prev_req).read().decode("utf-8"))
        assert 'direct_internet_access = "Disabled"' in prev_data["unified_diff"]

        # POST /api/fix/apply modifies file safely and rescans
        apply_req = urllib.request.Request(
            f"{base}/api/fix/apply",
            data=json.dumps({"rule_id": "INF-AWS-001"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Infera-Token": server.csrf_token},
            method="POST",
        )
        apply_data = json.loads(urllib.request.urlopen(apply_req).read().decode("utf-8"))
        assert 'direct_internet_access = "Disabled"' in tf_file.read_text(encoding="utf-8")
        assert apply_data["report"]["blast_radius"]["score"] <= report["blast_radius"]["score"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
