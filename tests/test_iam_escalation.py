"""Tests for offline AWS IAM, GCP IAM, and Kubernetes RBAC escalation analysis."""

from __future__ import annotations

from pathlib import Path

from infera.graph.builder import GraphBuilder
from infera.graph.iam_eval import (
    action_matches,
    detect_aws_passrole_escalation,
    detect_aws_self_escalation,
    detect_gcp_iam_escalation,
    detect_k8s_rbac_escalation,
    evaluate_aws_role_permissions,
)
from infera.models.graph import EdgeType
from infera.parsers import KubernetesParser, TerraformParser


def test_aws_action_matching_and_deny_precedence(tmp_path: Path) -> None:
    assert action_matches("s3:Get*", "s3:GetObject")
    assert action_matches("iam:*", "iam:PassRole")
    assert not action_matches("s3:Get*", "s3:PutObject")

    tf = tmp_path / "iam.tf"
    tf.write_text(
        '''
resource "aws_iam_role" "ml_role" {
  name = "ml-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "sagemaker.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "ml_allow" {
  name = "allow-esc"
  role = aws_iam_role.ml_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["iam:PassRole", "sagemaker:CreateNotebookInstance", "iam:AttachRolePolicy"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy" "ml_deny" {
  name = "deny-attach"
  role = aws_iam_role.ml_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Deny"
      Action = ["iam:AttachRolePolicy"]
      Resource = "*"
    }]
  })
}
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = TerraformParser().parse(tf, root_dir=tmp_path)
    graph = GraphBuilder().build(nodes)
    role = next(n for n in graph.nodes.values() if n.resource_type == "aws_iam_role")
    perms = evaluate_aws_role_permissions(role, graph)

    # Explicit Deny overrides Allow for iam:AttachRolePolicy
    assert not perms.effective_allows("iam:AttachRolePolicy", "*")
    assert detect_aws_self_escalation(perms) == []

    # PassRole + SageMaker CreateNotebookInstance still escalates
    pr = detect_aws_passrole_escalation(perms)
    assert any("iam:PassRole + sagemaker:createnotebookinstance" in h for h in pr)
    assert any(e.edge_type is EdgeType.ESCALATES_TO for e in graph.edges)


def test_aws_permissions_boundary_blocks_escalation(tmp_path: Path) -> None:
    tf = tmp_path / "bounded.tf"
    tf.write_text(
        '''
resource "aws_iam_policy" "boundary" {
  name = "ml-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::my-bucket/*" }]
  })
}

resource "aws_iam_role" "bounded_role" {
  name = "bounded-ml-role"
  permissions_boundary = aws_iam_policy.boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "sagemaker.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "broad" {
  name = "broad"
  role = aws_iam_role.bounded_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:PutRolePolicy", "iam:PassRole"], Resource = "*" }]
  })
}
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = TerraformParser().parse(tf, root_dir=tmp_path)
    graph = GraphBuilder().build(nodes)
    role = next(n for n in graph.nodes.values() if n.resource_type == "aws_iam_role")
    perms = evaluate_aws_role_permissions(role, graph)

    assert not perms.effective_allows("iam:PutRolePolicy", "*")
    assert detect_aws_self_escalation(perms) == []
    assert detect_aws_passrole_escalation(perms) == []


def test_aws_multihop_sts_assume_role_and_gcp_k8s_escalation(tmp_path: Path) -> None:
    tf = tmp_path / "chain.tf"
    tf.write_text(
        '''
resource "aws_iam_role" "entry_role" {
  name = "entry-ai-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "sagemaker.amazonaws.com" } }]
  })
}

resource "aws_iam_role" "admin_role" {
  name = "ai-admin-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::123456789012:root" } }]
  })
}

resource "aws_iam_role_policy" "jump" {
  name = "jump"
  role = aws_iam_role.entry_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::123456789012:role/ai-admin-role" }]
  })
}

resource "google_service_account" "vertex_sa" {
  account_id = "vertex-runner"
}

resource "google_project_iam_member" "bad_gcp" {
  project = "demo"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "serviceAccount:${google_service_account.vertex_sa.email}"
}
'''.lstrip(),
        encoding="utf-8",
    )
    tf_nodes = TerraformParser().parse(tf, root_dir=tmp_path)

    k8s = tmp_path / "rbac.yaml"
    k8s.write_text(
        """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: llm-sa
  namespace: default
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: llm-esc-role
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
  - apiGroups: [""]
    resources: ["pods", "pods/exec"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: llm-esc-binding
subjects:
  - kind: ServiceAccount
    name: llm-sa
    namespace: default
roleRef:
  kind: ClusterRole
  name: llm-esc-role
  apiGroup: rbac.authorization.k8s.io
""".lstrip(),
        encoding="utf-8",
    )
    k8s_nodes = KubernetesParser().parse(k8s, root_dir=tmp_path)
    graph = GraphBuilder().build([*tf_nodes, *k8s_nodes])

    esc_edges = [e for e in graph.edges if e.edge_type is EdgeType.ESCALATES_TO]
    assert any(e.label == "sts:AssumeRole" for e in esc_edges)
    assert any(e.label == "gcp iam escalation" for e in esc_edges)
    assert any(e.label == "rbac escalation" for e in esc_edges)

    gcp_member = next(n for n in graph.nodes.values() if n.resource_type == "google_project_iam_member")
    assert detect_gcp_iam_escalation(gcp_member)

    cr = next(n for n in graph.nodes.values() if n.resource_type == "k8s_clusterrole")
    rbac_hits = detect_k8s_rbac_escalation(cr)
    assert any("pods/exec" in h for h in rbac_hits)
    assert any("secrets read" in h for h in rbac_hits)
