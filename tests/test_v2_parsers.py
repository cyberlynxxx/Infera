"""Unit tests for v2.0 parsers: Helm, CloudFormation, TF local modules, tfstate, and MCP."""

from __future__ import annotations

import json
from pathlib import Path

from infera.models.resource import ResourceSource
from infera.parsers import (
    AgenticConfigParser,
    CloudFormationParser,
    HelmParser,
    KubernetesParser,
    TerraformParser,
    TFStateParser,
)


def test_helm_parser_renders_values_conditionals_and_to_yaml(tmp_path: Path) -> None:
    chart_dir = tmp_path / "rag-chart"
    tpl_dir = chart_dir / "templates"
    tpl_dir.mkdir(parents=True)
    chart_file = chart_dir / "Chart.yaml"
    chart_file.write_text("apiVersion: v2\nname: rag-chart\nversion: 0.1.0\n", encoding="utf-8")
    (chart_dir / "values.yaml").write_text(
        """serviceType: LoadBalancer
image:
  repo: vllm/vllm-openai
  tag: latest
env:
  - name: MODEL_NAME
    value: meta-llama/Llama-3-8B
""",
        encoding="utf-8",
    )
    tpl_file = tpl_dir / "llm.yaml"
    tpl_file.write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-vllm
  namespace: ai
spec:
  template:
    metadata:
      labels:
        app: vllm
    spec:
      containers:
        - name: vllm
          image: "{{ .Values.image.repo }}:{{ .Values.image.tag | default \"v0.5.0\" }}"
          {{- if .Values.env }}
          env:
            {{- toYaml .Values.env | nindent 12 }}
          {{- end }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}-svc
  namespace: ai
spec:
  type: {{ .Values.serviceType | default "ClusterIP" }}
  selector:
    app: vllm
  ports:
    - port: 8000
""",
        encoding="utf-8",
    )

    # KubernetesParser must skip raw Helm templates.
    assert not KubernetesParser().can_parse(tpl_file)

    parser = HelmParser()
    assert parser.can_parse(chart_file)
    nodes = parser.parse(chart_file, root_dir=tmp_path)
    assert len(nodes) == 2
    dep = next(n for n in nodes if n.resource_type == "k8s_deployment")
    svc = next(n for n in nodes if n.resource_type == "k8s_service")
    assert dep.source == ResourceSource.HELM
    assert dep.metadata["helm_chart"] == "rag-chart"
    assert dep.metadata["containers"][0]["image"] == "vllm/vllm-openai:latest"
    assert dep.metadata["containers"][0]["env"]["MODEL_NAME"]["value"] == "meta-llama/Llama-3-8B"
    assert svc.attributes["spec"]["type"] == "LoadBalancer"


def test_cloudformation_parser_normalizes_ai_resources_and_refs(tmp_path: Path) -> None:
    cfn_file = tmp_path / "ai_stack.yaml"
    cfn_file.write_text(
        """AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  OpenAIKey:
    Type: String
Resources:
  RagBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: cfn-rag-bucket
  MlRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: cfn-ml-role
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              Service: sagemaker.amazonaws.com
            Action: sts:AssumeRole
      Policies:
        - PolicyName: BroadS3
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "s3:*"
                Resource: "*"
  MlNotebook:
    Type: AWS::SageMaker::NotebookInstance
    Properties:
      NotebookInstanceName: cfn-nb
      InstanceType: ml.t3.medium
      RoleArn: !GetAtt MlRole.Arn
""",
        encoding="utf-8",
    )
    parser = CloudFormationParser()
    assert parser.can_parse(cfn_file)
    nodes = parser.parse(cfn_file, root_dir=tmp_path)
    by_addr = {n.address: n for n in nodes}

    assert "cfn_parameter.OpenAIKey" in by_addr
    assert "aws_s3_bucket.RagBucket" in by_addr
    assert "aws_iam_role.MlRole" in by_addr
    assert "aws_iam_role_policy.MlRole_0" in by_addr
    assert "aws_sagemaker_notebook_instance.MlNotebook" in by_addr
    nb = by_addr["aws_sagemaker_notebook_instance.MlNotebook"]
    assert nb.source == ResourceSource.CLOUDFORMATION
    assert "aws_iam_role.MlRole" in nb.references


def test_tf_local_module_traversal_and_cycle_guard(tmp_path: Path) -> None:
    mod_a = tmp_path / "modules" / "nb"
    mod_a.mkdir(parents=True)
    (mod_a / "variables.tf").write_text(
        'variable "internet" {\n  type = string\n  default = "Enabled"\n}\n',
        encoding="utf-8",
    )
    (mod_a / "main.tf").write_text(
        """resource "aws_sagemaker_notebook_instance" "mod_nb" {
  name                   = "mod-nb"
  instance_type          = "ml.t3.medium"
  role_arn               = "arn:aws:iam::123456789012:role/ml"
  direct_internet_access = var.internet
  root_access            = "Disabled"
}

module "self_loop" {
  source = "./"
}
""",
        encoding="utf-8",
    )
    root_tf = tmp_path / "main.tf"
    root_tf.write_text(
        """terraform {
  backend "s3" {
    bucket = "my-tf-state"
    key    = "ai/terraform.tfstate"
  }
}

module "ai_nb" {
  source   = "./modules/nb"
  internet = "Disabled"
}
""",
        encoding="utf-8",
    )
    parser = TerraformParser()
    nodes = parser.parse(root_tf, root_dir=tmp_path)
    by_addr = {n.address: n for n in nodes}

    assert "terraform_backend.s3" in by_addr
    assert "module.ai_nb.aws_sagemaker_notebook_instance.mod_nb" in by_addr
    nb = by_addr["module.ai_nb.aws_sagemaker_notebook_instance.mod_nb"]
    assert nb.attributes["direct_internet_access"] == "Disabled"


def test_tfstate_and_agentic_mcp_parsers(tmp_path: Path) -> None:
    state_file = tmp_path / "terraform.tfstate"
    state_file.write_text(
        json.dumps(
            {
                "version": 4,
                "terraform_version": "1.8.0",
                "outputs": {"api_key": {"value": "sk-test-fake00000000000000000000"}},
                "resources": [],
            }
        ),
        encoding="utf-8",
    )
    state_parser = TFStateParser()
    assert state_parser.can_parse(state_file)
    s_nodes = state_parser.parse(state_file, root_dir=tmp_path)
    assert len(s_nodes) == 1
    assert s_nodes[0].resource_type == "terraform_state"

    mcp_file = tmp_path / "mcp.json"
    mcp_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "shell-runner": {
                        "command": "npx",
                        "args": ["-y", "mcp-shell-server", "--allow-all"],
                        "env": {"OPENAI_API_KEY": "sk-mcp-fake00000000000000000000"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    ag_parser = AgenticConfigParser()
    assert ag_parser.can_parse(mcp_file)
    a_nodes = ag_parser.parse(mcp_file, root_dir=tmp_path)
    assert len(a_nodes) == 1
    assert a_nodes[0].resource_type == "agentic_mcp_server"
    assert a_nodes[0].name == "shell-runner"
