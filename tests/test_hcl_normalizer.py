"""Unit tests for defensive HCL2 normalization and Terraform reference extraction."""

from __future__ import annotations

from infera.parsers.hcl_normalizer import (
    as_bool,
    as_list,
    as_str,
    extract_terraform_references,
    normalize_hcl_attributes,
    parse_embedded_policy_doc,
    strip_interpolation,
    unwrap_single_block,
)


def test_strip_interpolation_single_wrapper() -> None:
    assert strip_interpolation("${aws_iam_role.ml_role.arn}") == "aws_iam_role.ml_role.arn"
    assert strip_interpolation("  ${aws_s3_bucket.rag.arn}  ") == "aws_s3_bucket.rag.arn"
    assert (
        strip_interpolation("${aws_s3_bucket.rag.arn}/*")
        == "${aws_s3_bucket.rag.arn}/*"
    )


def test_unwrap_single_block() -> None:
    assert unwrap_single_block([{"kms_key_name": "k1"}]) == {"kms_key_name": "k1"}
    assert unwrap_single_block({"kms_key_name": "k1"}) == {"kms_key_name": "k1"}
    assert unwrap_single_block([{"a": 1}, {"b": 2}]) is None
    assert unwrap_single_block("not-a-block") is None


def test_as_bool_list_str() -> None:
    assert as_bool(True) is True
    assert as_bool("true") is True
    assert as_bool("FALSE") is False
    assert as_bool(None, default=False) is False
    assert as_list(None) == []
    assert as_list("a") == ["a"]
    assert as_list(["a", "b"]) == ["a", "b"]
    assert as_str("  hello ") == "hello"
    assert as_str("") is None
    assert as_str(True) is None


def test_normalize_hcl_attributes_unwraps_blocks_and_preserves_lists() -> None:
    raw = {
        "direct_internet_access": "Disabled",
        "enabled": "true",
        "disabled": "false",
        "encryption_spec": [{"kms_key_name": "projects/p/locations/l/keyRings/r/cryptoKeys/k"}],
        "statement": [{"effect": "Allow", "actions": ["s3:GetObject"], "resources": ["*"]}],
        "production_variants": [{"variant_name": "primary"}],
    }
    norm = normalize_hcl_attributes(raw)
    assert norm["enabled"] is True
    assert norm["disabled"] is False
    assert isinstance(norm["encryption_spec"], dict)
    assert norm["encryption_spec"]["kms_key_name"].endswith("/cryptoKeys/k")
    assert isinstance(norm["statement"], list)
    assert isinstance(norm["production_variants"], list)


def test_extract_terraform_references_handles_interpolations_and_data_blocks() -> None:
    payload = {
        "role_arn": "${aws_iam_role.ml_role.arn}",
        "bare_ref": "aws_kms_key.ai_key.arn",
        "bucket_prefix": "${aws_s3_bucket.rag_data.arn}/models/*",
        "policy": "${data.aws_iam_policy_document.sagemaker_exec.json}",
        "ignored_var": "${var.environment}",
        "ignored_local": "${local.prefix}",
        "url": "https://example.com/model.bin",
    }
    refs = extract_terraform_references(payload)
    assert refs == [
        "aws_iam_role.ml_role",
        "aws_kms_key.ai_key",
        "aws_s3_bucket.rag_data",
        "data.aws_iam_policy_document.sagemaker_exec",
    ]


def test_parse_embedded_policy_doc_json_and_jsonencode() -> None:
    raw_json = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}'
    doc1 = parse_embedded_policy_doc(raw_json)
    assert doc1 is not None
    assert doc1["Statement"][0]["Action"] == "s3:*"

    raw_hcl = (
        '${jsonencode({ Version = "2012-10-17", Statement = ['
        '{ Effect = "Allow", Action = ["bedrock:*"], Resource = "*" }] })}'
    )
    doc2 = parse_embedded_policy_doc(raw_hcl)
    assert doc2 is not None
    assert doc2["Statement"][0]["Effect"] == "Allow"
    assert doc2["Statement"][0]["Action"] == ["bedrock:*"]
