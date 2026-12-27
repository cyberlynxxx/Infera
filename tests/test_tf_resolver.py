"""Tests for cross-file Terraform variable, tfvars, locals, and ternary resolution."""

from __future__ import annotations

from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.parsers.tf_resolver import TerraformResolver, is_unresolved


def test_tfvars_precedence_and_locals_chaining(tmp_path: Path) -> None:
    (tmp_path / "variables.tf").write_text(
        """variable "env" {
  type    = string
  default = "dev"
}

variable "direct_internet" {
  type    = string
  default = "Enabled"
}

variable "tier" {
  type    = string
  default = "base"
}
""",
        encoding="utf-8",
    )
    (tmp_path / "locals.tf").write_text(
        """locals {
  prefix      = "${var.env}-${var.tier}"
  bucket_name = "${local.prefix}-rag-corpus"
}
""",
        encoding="utf-8",
    )
    (tmp_path / "terraform.tfvars").write_text(
        'env = "staging"\n',
        encoding="utf-8",
    )
    (tmp_path / "override.auto.tfvars").write_text(
        'env = "prod"\ndirect_internet = "Disabled"\n',
        encoding="utf-8",
    )
    explicit_vf = tmp_path / "explicit.tfvars"
    explicit_vf.write_text('tier = "gold"\n', encoding="utf-8")

    resolver = TerraformResolver(var_files=[explicit_vf])
    ctx = resolver.build_context(tmp_path)
    assert ctx.variables["env"] == "prod"
    assert ctx.variables["direct_internet"] == "Disabled"
    assert ctx.variables["tier"] == "gold"
    assert ctx.locals_map["prefix"] == "prod-gold"
    assert ctx.locals_map["bucket_name"] == "prod-gold-rag-corpus"


def test_ternary_and_resource_ref_preservation(tmp_path: Path) -> None:
    (tmp_path / "variables.tf").write_text(
        """variable "is_prod" {
  type    = bool
  default = true
}

variable "env" {
  type    = string
  default = "prod"
}
""",
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        """resource "aws_iam_role" "ml_role" {
  name = "${var.env}-ml-role"
  assume_role_policy = "{}"
}

resource "aws_sagemaker_notebook_instance" "nb" {
  name                   = "${var.env}-nb"
  instance_type          = "ml.t3.medium"
  role_arn               = aws_iam_role.ml_role.arn
  direct_internet_access = var.is_prod ? "Disabled" : "Enabled"
  root_access            = var.is_prod ? "Disabled" : "Enabled"
  kms_key_id             = "arn:aws:kms:us-east-1:123456789012:key/abc"
  subnet_id              = "subnet-123"
}
""",
        encoding="utf-8",
    )

    result = ScanRunner().scan(tmp_path, include_chains=False)
    ids = {f.rule_id for f in result.active_findings}
    assert "INF-AWS-001" not in ids
    assert "INF-AWS-002" not in ids
    assert "INF-AWS-003" not in ids

    nb_node = next(
        n for n in result.graph.nodes.values() if n.address == "aws_sagemaker_notebook_instance.nb"
    )
    assert nb_node.attributes["name"] == "prod-nb"
    assert "aws_iam_role.ml_role" in nb_node.references


def test_unresolved_external_var_avoids_false_positive(tmp_path: Path) -> None:
    (tmp_path / "variables.tf").write_text(
        'variable "external_internet_mode" {\n  type = string\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        """resource "aws_sagemaker_notebook_instance" "nb" {
  name                   = "ext-nb"
  instance_type          = "ml.t3.medium"
  role_arn               = "arn:aws:iam::123456789012:role/ml"
  direct_internet_access = var.external_internet_mode
  root_access            = var.external_internet_mode
  kms_key_id             = "arn:aws:kms:us-east-1:123456789012:key/abc"
  subnet_id              = "subnet-123"
}
""",
        encoding="utf-8",
    )

    result = ScanRunner().scan(tmp_path, include_chains=False)
    nb_node = next(
        n for n in result.graph.nodes.values() if n.address == "aws_sagemaker_notebook_instance.nb"
    )
    assert is_unresolved(nb_node.attributes["direct_internet_access"])
    ids = {f.rule_id for f in result.active_findings}
    assert "INF-AWS-001" not in ids
    assert "INF-AWS-002" not in ids
