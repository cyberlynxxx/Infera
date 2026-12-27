"""Unit tests for Terraform, tfplan JSON, Kubernetes, Docker Compose, and IAM parsers."""

from __future__ import annotations

import json
from pathlib import Path

from infera.models.resource import CloudProvider, ResourceSource
from infera.parsers import (
    DockerComposeParser,
    IAMPolicyParser,
    KubernetesParser,
    TerraformParser,
)
from infera.parsers.base import resolve_hcl_block_lines
from infera.parsers.iam_policy import extract_assume_role_principals, extract_iam_statements


def test_resolve_hcl_block_lines_with_comments_and_heredoc() -> None:
    source = """# Top comment
resource "aws_iam_role_policy" "ml_policy" {
  name = "ml-policy"
  # brace inside comment }
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
}
EOF
}

resource "aws_s3_bucket" "rag" {
  bucket = "my-rag-bucket"
}
"""
    assert resolve_hcl_block_lines(source, "resource", "aws_iam_role_policy", "ml_policy") == (2, 11)
    assert resolve_hcl_block_lines(source, "resource", "aws_s3_bucket", "rag") == (13, 15)


def test_terraform_hcl_parser_extracts_resources_data_and_refs(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        """
data "aws_iam_policy_document" "exec" {
  statement {
    effect    = "Allow"
    actions   = ["s3:*"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "ml_role" {
  name = "ml-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "sagemaker.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_sagemaker_notebook_instance" "nb" {
  name          = "ml-nb"
  role_arn      = aws_iam_role.ml_role.arn
  instance_type = "ml.t3.medium"
}
""",
        encoding="utf-8",
    )
    parser = TerraformParser()
    assert parser.can_parse(tf)
    nodes = parser.parse(tf, root_dir=tmp_path)
    by_addr = {n.address: n for n in nodes}

    assert "data.aws_iam_policy_document.exec" in by_addr
    assert "aws_iam_role.ml_role" in by_addr
    assert "aws_sagemaker_notebook_instance.nb" in by_addr

    nb = by_addr["aws_sagemaker_notebook_instance.nb"]
    assert nb.provider == CloudProvider.AWS
    assert nb.source == ResourceSource.TERRAFORM
    assert "aws_iam_role.ml_role" in nb.references
    assert nb.location.start_line == 22

    principals = extract_assume_role_principals(by_addr["aws_iam_role.ml_role"])
    assert "sagemaker.amazonaws.com" in principals

    stmts = extract_iam_statements(by_addr["data.aws_iam_policy_document.exec"])
    assert stmts[0]["Action"] == ["s3:*"]


def test_terraform_plan_json_parser(tmp_path: Path) -> None:
    plan_file = tmp_path / "tfplan.json"
    plan_data = {
        "format_version": "1.2",
        "terraform_version": "1.8.0",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_sagemaker_notebook_instance.nb",
                        "mode": "managed",
                        "type": "aws_sagemaker_notebook_instance",
                        "name": "nb",
                        "values": {
                            "name": "nb-plan",
                            "direct_internet_access": "Enabled",
                        },
                    }
                ],
                "child_modules": [
                    {
                        "address": "module.ai",
                        "resources": [
                            {
                                "address": "module.ai.azurerm_cognitive_account.openai",
                                "mode": "managed",
                                "type": "azurerm_cognitive_account",
                                "name": "openai",
                                "values": {"kind": "OpenAI", "local_auth_enabled": True},
                            }
                        ],
                    }
                ],
            }
        },
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_sagemaker_notebook_instance.nb",
                        "expressions": {
                            "role_arn": {"references": ["aws_iam_role.exec.arn"]}
                        },
                    }
                ]
            }
        },
    }
    plan_file.write_text(json.dumps(plan_data), encoding="utf-8")

    parser = TerraformParser()
    assert parser.can_parse(plan_file)
    nodes = parser.parse(plan_file, root_dir=tmp_path)
    assert len(nodes) == 2
    nb = next(n for n in nodes if n.name == "nb")
    assert nb.source == ResourceSource.TERRAFORM_PLAN
    assert "aws_iam_role.exec" in nb.references
    az = next(n for n in nodes if n.name == "openai")
    assert az.provider == CloudProvider.AZURE


def test_kubernetes_multidoc_parser(tmp_path: Path) -> None:
    manifest = tmp_path / "llm.yaml"
    manifest.write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-server
  namespace: ml
spec:
  template:
    metadata:
      labels:
        app: vllm
    spec:
      serviceAccountName: vllm-sa
      containers:
        - name: vllm
          image: vllm/vllm-openai:latest
          env:
            - name: OPENAI_API_KEY
              value: "sk-test-fake00000000000000000000"
            - name: HF_TOKEN
              valueFrom:
                secretKeyRef:
                  name: hf-secret
                  key: token
---
apiVersion: v1
kind: Service
metadata:
  name: vllm-svc
  namespace: ml
spec:
  type: LoadBalancer
  selector:
    app: vllm
  ports:
    - port: 8000
""",
        encoding="utf-8",
    )
    parser = KubernetesParser()
    assert parser.can_parse(manifest)
    nodes = parser.parse(manifest, root_dir=tmp_path)
    assert len(nodes) == 2
    dep = nodes[0]
    svc = nodes[1]
    assert dep.address == "Deployment/ml/vllm-server"
    assert dep.metadata["containers"][0]["env"]["OPENAI_API_KEY"]["from_ref"] is False
    assert dep.metadata["containers"][0]["env"]["HF_TOKEN"]["from_ref"] is True
    assert svc.address == "Service/ml/vllm-svc"
    assert svc.location.start_line > dep.location.start_line


def test_docker_compose_parser(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """services:
  qdrant:
    image: qdrant/qdrant:v1.9.0
    ports:
      - "0.0.0.0:6333:6333"
    environment:
      - QDRANT__SERVICE__ENABLE_TLS=false
  litellm:
    image: ghcr.io/berriai/litellm:main-latest
    depends_on:
      - qdrant
    ports:
      - "4000:4000"
    environment:
      QDRANT_URL: http://qdrant:6333
""",
        encoding="utf-8",
    )
    parser = DockerComposeParser()
    assert parser.can_parse(compose)
    nodes = parser.parse(compose, root_dir=tmp_path)
    assert len(nodes) == 2
    qdrant, litellm = nodes[0], nodes[1]
    assert qdrant.address == "service/qdrant"
    assert qdrant.attributes["ports"][0]["host_ip"] == "0.0.0.0"
    assert qdrant.attributes["ports"][0]["host_port"] == "6333"
    assert qdrant.location.start_line == 2
    assert litellm.location.start_line == 8
    assert "service/qdrant" in litellm.references
    assert litellm.attributes["environment"]["QDRANT_URL"] == "http://qdrant:6333"


def test_iam_policy_json_parser(tmp_path: Path) -> None:
    policy = tmp_path / "bedrock_policy.json"
    policy.write_text(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"}
                ],
            }
        ),
        encoding="utf-8",
    )
    parser = IAMPolicyParser()
    assert parser.can_parse(policy)
    nodes = parser.parse(policy, root_dir=tmp_path)
    assert len(nodes) == 1
    assert nodes[0].provider == CloudProvider.AWS
    stmts = extract_iam_statements(nodes[0])
    assert stmts[0]["Action"] == ["bedrock:*"]
