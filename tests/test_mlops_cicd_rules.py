"""Tests for MLOps (INF-MLO-001..004), CI/CD OIDC (INF-CICD-001..004), and chains 005/006."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import finding_ids, scan_path


def test_mlops_rules_true_positives(tmp_path: Path) -> None:
    manifest = tmp_path / "mlops_vuln.yaml"
    manifest.write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: ray-llm
  namespace: mlops
spec:
  template:
    metadata:
      labels:
        app: ray-llm
    spec:
      containers:
        - name: ray
          image: rayproject/ray:latest
          securityContext:
            privileged: true
            runAsUser: 0
          args:
            - "--model"
            - "meta-llama/Llama-3-8B"
            - "--trust-remote-code"
          env:
            - name: ALLOW_PICKLE
              value: "true"
          ports:
            - containerPort: 8265
---
apiVersion: v1
kind: Service
metadata:
  name: ray-svc
  namespace: mlops
spec:
  type: LoadBalancer
  selector:
    app: ray-llm
  ports:
    - port: 8265
      targetPort: 8265
""",
        encoding="utf-8",
    )
    ids = finding_ids(scan_path(manifest, include_chains=True))
    expected = {"INF-MLO-001", "INF-MLO-002", "INF-MLO-003", "INF-MLO-004", "INF-CHN-006"}
    assert expected.issubset(ids), f"Missing rules: {expected - ids}"


def test_mlops_rules_true_negatives(tmp_path: Path) -> None:
    manifest = tmp_path / "mlops_secure.yaml"
    manifest.write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-pinned
  namespace: mlops
spec:
  template:
    metadata:
      labels:
        app: vllm-pinned
    spec:
      containers:
        - name: vllm
          image: vllm/vllm-openai:v0.5.4
          securityContext:
            privileged: false
            runAsUser: 1000
          args:
            - "--model"
            - "meta-llama/Llama-3-8B"
            - "--revision"
            - "8f3c2d1a0b9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c"
          env:
            - name: TRUST_REMOTE_CODE
              value: "false"
            - name: ALLOW_PICKLE
              value: "false"
            - name: RAY_AUTH_TOKEN
              valueFrom:
                secretKeyRef:
                  name: ray-auth
                  key: token
          resources:
            limits:
              memory: "32Gi"
              nvidia.com/gpu: "1"
          ports:
            - containerPort: 8000
---
apiVersion: v1
kind: Service
metadata:
  name: vllm-svc
  namespace: mlops
spec:
  type: ClusterIP
  selector:
    app: vllm-pinned
  ports:
    - port: 8000
      targetPort: 8000
""",
        encoding="utf-8",
    )
    ids = finding_ids(scan_path(manifest, include_chains=True))
    forbidden = {"INF-MLO-001", "INF-MLO-002", "INF-MLO-003", "INF-MLO-004", "INF-CHN-006"}
    assert not (forbidden & ids), f"Unexpected false positives: {forbidden & ids}"


def test_cicd_oidc_rules_and_chain_005_true_positives(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "deploy-ai.yml").write_text(
        """name: Deploy AI
on:
  pull_request_target:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ai-deployer
          aws-region: us-east-1
      - run: echo ${{ secrets.OPENAI_API_KEY }}
""",
        encoding="utf-8",
    )
    (tmp_path / "iam.tf").write_text(
        """resource "aws_iam_role" "ai_deployer" {
  name = "ai-deployer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:my-org/*"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "ai_deployer_pol" {
  name = "ai-deployer-pol"
  role = aws_iam_role.ai_deployer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "bedrock:*"]
      Resource = "*"
    }]
  })
}
""",
        encoding="utf-8",
    )
    ids = finding_ids(scan_path(tmp_path, include_chains=True))
    expected = {
        "INF-CICD-001",
        "INF-CICD-002",
        "INF-CICD-003",
        "INF-CICD-004",
        "INF-CHN-005",
    }
    assert expected.issubset(ids), f"Missing CI/CD rules: {expected - ids}"


def test_cicd_oidc_rules_true_negatives(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "deploy-ai-secure.yml").write_text(
        """name: Secure Deploy AI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ai-deployer-safe
          aws-region: us-east-1
      - env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: python deploy.py
""",
        encoding="utf-8",
    )
    (tmp_path / "iam.tf").write_text(
        """resource "aws_iam_role" "ai_deployer_safe" {
  name = "ai-deployer-safe"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:cyberlynxxx/infera:ref:refs/heads/main"
        }
      }
    }]
  })
}
""",
        encoding="utf-8",
    )
    ids = finding_ids(scan_path(tmp_path, include_chains=True))
    forbidden = {
        "INF-CICD-001",
        "INF-CICD-002",
        "INF-CICD-003",
        "INF-CICD-004",
        "INF-CHN-005",
    }
    assert not (forbidden & ids), f"Unexpected CI/CD false positives: {forbidden & ids}"
