"""AWS AI & LLM Infrastructure security rules (INF-AWS-001 .. INF-AWS-008)."""

from __future__ import annotations

import base64
import re
from typing import Any

from infera.graph.analyzer import (
    find_wildcard_ai_statements,
    is_ai_iam_policy,
    is_ai_named,
    is_sagemaker_notebook_public,
)
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import EdgeType, InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import (
    as_bool,
    as_list,
    as_str,
    parse_embedded_policy_doc,
    unwrap_single_block,
)
from infera.parsers.tf_resolver import is_unresolved
from infera.rules.registry import RuleRegistry


def _make_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
) -> Finding:
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        provider=meta.provider,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=node.location,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_AWS_001 = RuleMetadata(
    rule_id="INF-AWS-001",
    title="SageMaker Notebook Direct Internet Access Enabled",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_notebook_instance"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "SageMaker notebook instances with direct internet access enabled (or omitted, "
        "since AWS defaults to Enabled) bypass VPC egress controls and expose training "
        "environments to data exfiltration and supply-chain risks."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `direct_internet_access = \"Disabled\"` on the notebook instance.",
            "Place the notebook in a private VPC subnet and attach a restrictive security group.",
            "Use VPC Interface Endpoints (PrivateLink) for SageMaker, S3, and ECR access.",
        ],
        patch_snippet=(
            'resource "aws_sagemaker_notebook_instance" "secure" {\n'
            '  direct_internet_access = "Disabled"\n'
            "  subnet_id              = aws_subnet.private_ml.id\n"
            "  security_groups        = [aws_security_group.sagemaker.id]\n"
            "}"
        ),
    ),
)

INF_AWS_002 = RuleMetadata(
    rule_id="INF-AWS-002",
    title="SageMaker Notebook Root Access Enabled",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_notebook_instance"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "Root access is enabled (or omitted, defaulting to Enabled) on this SageMaker "
        "notebook instance, allowing arbitrary host modification, credential harvesting, "
        "and privilege escalation via notebook code execution."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `root_access = \"Disabled\"` on the notebook instance.",
            "Pre-install required packages via lifecycle configurations or custom images.",
        ],
        patch_snippet=(
            'resource "aws_sagemaker_notebook_instance" "secure" {\n'
            '  root_access = "Disabled"\n'
            "}"
        ),
    ),
)

INF_AWS_003 = RuleMetadata(
    rule_id="INF-AWS-003",
    title="SageMaker Notebook or Domain Missing KMS Encryption or VPC Isolation",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_notebook_instance", "aws_sagemaker_domain"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "SageMaker notebooks and Studio domains without a customer-managed KMS key or "
        "VPC/subnet placement expose stored model artifacts, prompts, and datasets to "
        "unauthorized access and lack network boundary enforcement."
    ),
    remediation=RemediationPatch(
        steps=[
            "Configure `kms_key_id` with a customer-managed AWS KMS key.",
            "Attach `subnet_id` (notebook) or `vpc_id` and `subnet_ids` (domain).",
        ],
        patch_snippet=(
            'resource "aws_sagemaker_notebook_instance" "secure" {\n'
            "  kms_key_id      = aws_kms_key.ml_key.arn\n"
            "  subnet_id       = aws_subnet.private_ml.id\n"
            "  security_groups = [aws_security_group.sagemaker.id]\n"
            "}"
        ),
    ),
)

INF_AWS_004 = RuleMetadata(
    rule_id="INF-AWS-004",
    title="SageMaker Endpoint Configuration Missing KMS Encryption",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_endpoint_configuration"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "SageMaker endpoint configurations lacking `kms_key_arn` or unencrypted "
        "`data_capture_config` destinations store inference payloads, prompts, and model "
        "outputs without customer-managed encryption at rest."
    ),
    remediation=RemediationPatch(
        steps=[
            "Set `kms_key_arn` on the endpoint configuration.",
            "When `data_capture_config` is enabled, set `kms_key_id` and ensure the target S3 bucket uses SSE-KMS.",
        ],
        patch_snippet=(
            'resource "aws_sagemaker_endpoint_configuration" "secure" {\n'
            "  kms_key_arn = aws_kms_key.ml_key.arn\n"
            "  data_capture_config {\n"
            "    enable_capture              = true\n"
            "    kms_key_id                  = aws_kms_key.ml_key.arn\n"
            "    destination_s3_uri          = \"s3://${aws_s3_bucket.capture.id}/data\"\n"
            "    initial_sampling_percentage = 20\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AWS_005 = RuleMetadata(
    rule_id="INF-AWS-005",
    title="Bedrock Model Invocation Logging Persists Raw Content Without KMS",
    severity=Severity.MEDIUM,
    provider=CloudProvider.AWS,
    target_types=["aws_bedrock_model_invocation_logging_configuration"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0024"]),
    description=(
        "Bedrock model invocation logging has text or image data delivery enabled, "
        "writing raw prompts and completions to CloudWatch Logs or S3 without "
        "explicit customer-managed KMS encryption on the destination."
    ),
    remediation=RemediationPatch(
        steps=[
            "Disable `text_data_delivery_enabled` / `image_data_delivery_enabled` unless required.",
            "If raw payload logging is required, encrypt destination CloudWatch Log Groups and S3 buckets with a customer-managed KMS key.",
        ],
        patch_snippet=(
            'resource "aws_bedrock_model_invocation_logging_configuration" "secure" {\n'
            "  logging_config {\n"
            "    text_data_delivery_enabled  = false\n"
            "    image_data_delivery_enabled = false\n"
            "    s3_config {\n"
            "      bucket_name = aws_s3_bucket.bedrock_logs.id\n"
            "      kms_key_id  = aws_kms_key.bedrock_logs.arn\n"
            "    }\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AWS_006 = RuleMetadata(
    rule_id="INF-AWS-006",
    title="Bedrock Agent Missing Guardrail Configuration",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_bedrockagent_agent"],
    compliance=ComplianceMapping(owasp_llm=["LLM01"], mitre_atlas=["AML.T0051"]),
    description=(
        "This AWS Bedrock Agent does not attach a `guardrail_configuration` with a "
        "`guardrail_identifier`, leaving prompt injection, sensitive data leakage, and "
        "unsafe tool invocation unmitigated at the model boundary."
    ),
    remediation=RemediationPatch(
        steps=[
            "Provision an `aws_bedrock_guardrail` with prompt-attack and PII filters.",
            "Attach `guardrail_configuration` specifying `guardrail_identifier` and `guardrail_version`.",
        ],
        patch_snippet=(
            'resource "aws_bedrockagent_agent" "secure" {\n'
            "  guardrail_configuration {\n"
            "    guardrail_identifier = aws_bedrock_guardrail.main.guardrail_id\n"
            "    guardrail_version    = aws_bedrock_guardrail_version.v1.version\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AWS_007 = RuleMetadata(
    rule_id="INF-AWS-007",
    title="Bedrock Knowledge Base Vector Storage Lacks KMS Encryption or Uses Plaintext Secret",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_bedrockagent_knowledge_base"],
    compliance=ComplianceMapping(owasp_llm=["LLM08"], mitre_atlas=["AML.T0020"]),
    description=(
        "This Bedrock Knowledge Base connects to a vector store configuration lacking "
        "a customer-managed KMS encryption key or referencing a plaintext credential "
        "instead of an AWS Secrets Manager ARN."
    ),
    remediation=RemediationPatch(
        steps=[
            "Encrypt the backing OpenSearch Serverless collection or vector store using a customer-managed KMS key.",
            "Store vector DB credentials in AWS Secrets Manager and reference them via `credentials_secret_arn`.",
        ],
        patch_snippet=(
            'resource "aws_bedrockagent_knowledge_base" "secure" {\n'
            "  storage_configuration {\n"
            '    type = "OPENSEARCH_SERVERLESS"\n'
            "    opensearch_serverless_configuration {\n"
            "      collection_arn    = aws_opensearchserverless_collection.rag.arn\n"
            "      vector_index_name = \"rag-index\"\n"
            "      kms_key_arn       = aws_kms_key.rag_key.arn\n"
            "    }\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AWS_008 = RuleMetadata(
    rule_id="INF-AWS-008",
    title="Over-Privileged Wildcard IAM Policy Attached to AI Role",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=[
        "aws_iam_role_policy",
        "aws_iam_policy",
        "iam_policy_document",
    ],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "An IAM policy associated with a SageMaker, Bedrock, or AI/ML execution role "
        "grants wildcard permissions (`*`, `s3:*`, `bedrock:*`, `iam:*`, `sagemaker:*`) "
        "on `Resource: \"*\"`, enabling full lateral movement and model/data compromise."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace wildcard actions with the minimal explicit API actions required.",
            "Scope `Resource` to exact S3 bucket prefixes, model ARNs, or KMS keys.",
        ],
        patch_snippet=(
            'statement {\n'
            '  effect    = "Allow"\n'
            '  actions   = ["s3:GetObject", "s3:ListBucket"]\n'
            "  resources = [aws_s3_bucket.rag.arn, \"${aws_s3_bucket.rag.arn}/*\"]\n"
            "}"
        ),
    ),
)


INF_AWS_009 = RuleMetadata(
    rule_id="INF-AWS-009",
    title="AI/Training/RAG S3 Bucket Missing Public Access Block or KMS Encryption",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_s3_bucket"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "An S3 bucket storing AI training data, RAG corpora, or model weights lacks "
        "a linked `aws_s3_bucket_public_access_block` with all four flags set to `true` "
        "or lacks a KMS `aws_s3_bucket_server_side_encryption_configuration`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Attach an `aws_s3_bucket_public_access_block` with all 4 flags set to `true`.",
            "Attach an `aws_s3_bucket_server_side_encryption_configuration` using `sse_algorithm = \"aws:kms\"` and a customer-managed KMS key.",
        ],
        patch_snippet=(
            'resource "aws_s3_bucket_public_access_block" "rag_pab" {\n'
            "  bucket                  = aws_s3_bucket.rag_data.id\n"
            "  block_public_acls       = true\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}"
        ),
    ),
)

INF_AWS_010 = RuleMetadata(
    rule_id="INF-AWS-010",
    title="Bedrock Guardrail Missing PII Redaction or Content Filters",
    severity=Severity.MEDIUM,
    provider=CloudProvider.AWS,
    target_types=["aws_bedrock_guardrail"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0051"]),
    description=(
        "An `aws_bedrock_guardrail` resource omits `sensitive_information_policy_config` "
        "(PII detection/redaction) or `content_policy_config` (prompt-attack and harmful "
        "content filtering), weakening runtime LLM safety boundaries."
    ),
    remediation=RemediationPatch(
        steps=[
            "Add `sensitive_information_policy_config` to block or anonymize PII entities.",
            "Add `content_policy_config` with `PROMPT_ATTACK` and harmful-content filters.",
        ],
        patch_snippet=(
            'resource "aws_bedrock_guardrail" "secure" {\n'
            "  sensitive_information_policy_config {\n"
            "    pii_entities_config {\n"
            '      action = "ANONYMIZE"\n'
            '      type   = "EMAIL"\n'
            "    }\n"
            "  }\n"
            "  content_policy_config {\n"
            "    filters_config {\n"
            '      input_strength  = "HIGH"\n'
            '      output_strength = "HIGH"\n'
            '      type            = "PROMPT_ATTACK"\n'
            "    }\n"
            "  }\n"
            "}"
        ),
    ),
)


INF_AWS_011 = RuleMetadata(
    rule_id="INF-AWS-011",
    title="SageMaker Lifecycle Script Executes Unverified Remote Code or chmod 777",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_notebook_instance_lifecycle_configuration"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A SageMaker notebook lifecycle script executes remote shell downloads "
        "(`curl ... | bash`, `wget ... | sh`), installs packages from plaintext `http://` "
        "URLs, or weakens host permissions (`chmod 777`)."
    ),
    remediation=RemediationPatch(
        steps=[
            "Verify downloaded artifacts with SHA-256 checksums over HTTPS instead of piping directly to a shell.",
            "Replace `chmod 777` with least-privilege permissions and pin pip packages from HTTPS mirrors.",
        ],
        patch_snippet=(
            "# Download and verify checksum before execution:\n"
            "curl -fsSL https://repo.internal.example/setup.sh -o setup.sh\n"
            "echo '<sha256>  setup.sh' | sha256sum -c -\n"
            "bash setup.sh"
        ),
    ),
)

INF_AWS_012 = RuleMetadata(
    rule_id="INF-AWS-012",
    title="Bedrock Custom Model / Fine-Tuning Job Missing VPC or KMS Encryption",
    severity=Severity.HIGH,
    provider=CloudProvider.AWS,
    target_types=["aws_bedrock_custom_model", "aws_bedrock_model_customization_job"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A Bedrock fine-tuning job or custom model omits `vpc_config` or "
        "`custom_model_kms_key_id`, leaving proprietary training datasets and model weights "
        "unencrypted or exposed outside private VPC boundaries."
    ),
    remediation=RemediationPatch(
        steps=[
            "Attach `vpc_config` with private subnets and restrictive security groups.",
            "Set `custom_model_kms_key_id` using a customer-managed AWS KMS key.",
        ],
        patch_snippet=(
            'resource "aws_bedrock_model_customization_job" "secure" {\n'
            "  custom_model_kms_key_id = aws_kms_key.ml_key.arn\n"
            "  vpc_config {\n"
            "    security_group_ids = [aws_security_group.bedrock.id]\n"
            "    subnet_ids         = [aws_subnet.private_ml.id]\n"
            "  }\n"
            "}"
        ),
    ),
)

INF_AWS_013 = RuleMetadata(
    rule_id="INF-AWS-013",
    title="SageMaker Feature Group Missing KMS Encryption or Model Lacks Network Isolation",
    severity=Severity.MEDIUM,
    provider=CloudProvider.AWS,
    target_types=["aws_sagemaker_feature_group", "aws_sagemaker_model"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A SageMaker Feature Group omits KMS encryption on its online or offline store, "
        "or a SageMaker Model leaves `enable_network_isolation = false` (or omitted), "
        "allowing outbound egress from model containers."
    ),
    remediation=RemediationPatch(
        steps=[
            "Configure `security_config { kms_key_id = ... }` on Feature Group stores.",
            "Set `enable_network_isolation = true` on `aws_sagemaker_model`.",
        ],
        patch_snippet=(
            'resource "aws_sagemaker_model" "secure" {\n'
            "  enable_network_isolation = true\n"
            "}"
        ),
    ),
)


def _eval_aws_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if is_sagemaker_notebook_public(node):
        raw = as_str(node.attributes.get("direct_internet_access"))
        ev = (
            f"direct_internet_access is \"{raw}\""
            if raw
            else "direct_internet_access is omitted (defaults to Enabled in AWS)"
        )
        return [_make_finding(INF_AWS_001, node, ev)]
    return []


def _eval_aws_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    raw_val = node.attributes.get("root_access")
    if is_unresolved(raw_val):
        return []
    raw = as_str(raw_val)
    if raw is None or raw.lower() == "enabled":
        ev = (
            f"root_access is \"{raw}\""
            if raw
            else "root_access is omitted (defaults to Enabled in AWS)"
        )
        return [_make_finding(INF_AWS_002, node, ev)]
    return []


def _eval_aws_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if not as_str(node.attributes.get("kms_key_id")):
        issues.append("missing kms_key_id")
    if node.resource_type == "aws_sagemaker_notebook_instance":
        if not as_str(node.attributes.get("subnet_id")):
            issues.append("missing subnet_id (no VPC isolation)")
    else:
        if not as_str(node.attributes.get("vpc_id")):
            issues.append("missing vpc_id")
        subnets = as_list(node.attributes.get("subnet_ids"))
        if not subnets:
            issues.append("missing subnet_ids")
    if issues:
        return [_make_finding(INF_AWS_003, node, "; ".join(issues))]
    return []


def _eval_aws_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    top_kms = as_str(node.attributes.get("kms_key_arn"))
    variants = as_list(node.attributes.get("production_variants"))
    variant_has_kms = any(
        isinstance(v, dict) and bool(as_str(v.get("kms_key_arn")))
        for v in variants
    )
    if not top_kms and not variant_has_kms:
        issues.append("missing kms_key_arn on endpoint configuration")

    data_capture = unwrap_single_block(node.attributes.get("data_capture_config"))
    if data_capture is not None:
        enabled = as_bool(data_capture.get("enable_capture"), default=True)
        if enabled is not False:
            cap_kms = as_str(data_capture.get("kms_key_id"))
            dest_s3 = as_str(data_capture.get("destination_s3_uri")) or ""
            if not cap_kms:
                issues.append("data_capture_config missing kms_key_id")
            if dest_s3 and _is_s3_uri_unencrypted(dest_s3, node, graph):
                issues.append(f"data_capture_config destination {dest_s3} lacks KMS encryption")

    if issues:
        return [_make_finding(INF_AWS_004, node, "; ".join(issues))]
    return []


def _is_s3_uri_unencrypted(
    s3_uri: str,
    node: ResourceNode,
    graph: InfrastructureGraph,
) -> bool:
    scope = str(node.metadata.get("scope", "."))
    for bucket in graph.get_by_type("aws_s3_bucket"):
        bname = as_str(bucket.attributes.get("bucket")) or bucket.name
        if bname in s3_uri or bucket.address in node.references:
            has_inline_sse = bool(bucket.attributes.get("server_side_encryption_configuration"))
            has_ext_sse = any(
                sse.metadata.get("scope", ".") == scope
                and (
                    bucket.address in sse.references
                    or (as_str(sse.attributes.get("bucket")) or "") == bname
                )
                for sse in graph.get_by_type("aws_s3_bucket_server_side_encryption_configuration")
            )
            return not (has_inline_sse or has_ext_sse)
    return False


def _eval_aws_005(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    cfg = unwrap_single_block(node.attributes.get("logging_config")) or node.attributes
    text_enabled = as_bool(cfg.get("text_data_delivery_enabled"), default=False) is True
    image_enabled = as_bool(cfg.get("image_data_delivery_enabled"), default=False) is True
    if not (text_enabled or image_enabled):
        return []

    s3_cfg = unwrap_single_block(cfg.get("s3_config"))
    cw_cfg = unwrap_single_block(cfg.get("cloudwatch_config"))
    has_kms = bool(as_str(cfg.get("kms_key_id")) or as_str(cfg.get("kms_key_arn")))
    if s3_cfg is not None and as_str(s3_cfg.get("kms_key_id")):
        has_kms = True
    if cw_cfg is not None and as_str(cw_cfg.get("kms_key_id")):
        has_kms = True
    # Check referenced CloudWatch log group or S3 encryption config.
    if not has_kms:
        scope = str(node.metadata.get("scope", "."))
        for ref in node.references:
            target = graph.get_by_address(ref, scope=scope)
            if target is not None and as_str(target.attributes.get("kms_key_id")):
                has_kms = True
                break
    if not has_kms:
        enabled_types = [
            name
            for name, flag in (
                ("text_data_delivery_enabled", text_enabled),
                ("image_data_delivery_enabled", image_enabled),
            )
            if flag
        ]
        return [
            _make_finding(
                INF_AWS_005,
                node,
                f"{', '.join(enabled_types)} = true without KMS encryption on logging destination",
            )
        ]
    return []


def _eval_aws_006(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    guardrail = unwrap_single_block(node.attributes.get("guardrail_configuration"))
    if guardrail is None or not as_str(guardrail.get("guardrail_identifier")):
        return [
            _make_finding(
                INF_AWS_006,
                node,
                "guardrail_configuration missing or guardrail_identifier not set",
            )
        ]
    return []


def _linked_oss_encryption_uses_aws_owned_key(
    kb_node: ResourceNode,
    graph: InfrastructureGraph,
) -> bool:
    for edge in graph.outgoing(kb_node.id, {EdgeType.CONNECTS_TO}):
        col = graph.nodes.get(edge.target_id)
        if col is None or col.resource_type != "aws_opensearchserverless_collection":
            continue
        for pol_edge in graph.outgoing(col.id, {EdgeType.REFERENCES}):
            pol = graph.nodes.get(pol_edge.target_id)
            if pol is None or pol.resource_type != "aws_opensearchserverless_security_policy":
                continue
            if (as_str(pol.attributes.get("type")) or "").lower() != "encryption":
                continue
            doc = parse_embedded_policy_doc(pol.attributes.get("policy"))
            if doc is not None and doc.get("AWSOwnedKey") is True:
                return True
            if doc is not None and not doc.get("KmsARN"):
                return True
    return False


def _eval_aws_007(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    storage = unwrap_single_block(node.attributes.get("storage_configuration"))
    if storage is None:
        return [_make_finding(INF_AWS_007, node, "storage_configuration missing")]

    issues: list[str] = []
    oss_cfg = unwrap_single_block(storage.get("opensearch_serverless_configuration"))
    pinecone_cfg = unwrap_single_block(storage.get("pinecone_configuration"))
    rds_cfg = unwrap_single_block(storage.get("rds_configuration"))
    redis_cfg = unwrap_single_block(storage.get("redis_enterprise_cloud_configuration"))

    def _check_secret_arn(cfg: dict[str, Any], label: str) -> None:
        secret = as_str(cfg.get("credentials_secret_arn"))
        if not secret:
            issues.append(f"{label} missing credentials_secret_arn")
        elif not secret.startswith("arn:aws") and "aws_secretsmanager_secret" not in secret:
            issues.append(f"{label} credentials_secret_arn does not reference Secrets Manager")

    if oss_cfg is not None:
        has_kms = bool(as_str(oss_cfg.get("kms_key_arn")))
        if not has_kms and _linked_oss_encryption_uses_aws_owned_key(node, graph):
            issues.append("OpenSearch Serverless encryption policy uses AWSOwnedKey without KMS ARN")
        elif not has_kms:
            # Verify if any linked OSS encryption policy specifies a KmsARN.
            linked_has_kms = False
            for edge in graph.outgoing(node.id, {EdgeType.CONNECTS_TO}):
                col = graph.nodes.get(edge.target_id)
                if col is None:
                    continue
                for pe in graph.outgoing(col.id, {EdgeType.REFERENCES}):
                    pol = graph.nodes.get(pe.target_id)
                    if pol is None or pol.resource_type != "aws_opensearchserverless_security_policy":
                        continue
                    if (as_str(pol.attributes.get("type")) or "").lower() == "encryption":
                        doc = parse_embedded_policy_doc(pol.attributes.get("policy"))
                        if doc is not None and bool(doc.get("KmsARN")):
                            linked_has_kms = True
            if not linked_has_kms:
                issues.append("opensearch_serverless_configuration missing kms_key_arn")
    elif pinecone_cfg is not None:
        _check_secret_arn(pinecone_cfg, "pinecone_configuration")
        if not as_str(pinecone_cfg.get("kms_key_arn")):
            issues.append("pinecone_configuration missing kms_key_arn")
    elif rds_cfg is not None:
        _check_secret_arn(rds_cfg, "rds_configuration")
        if not as_str(rds_cfg.get("kms_key_arn")):
            issues.append("rds_configuration missing kms_key_arn")
    elif redis_cfg is not None:
        _check_secret_arn(redis_cfg, "redis_enterprise_cloud_configuration")
        if not as_str(redis_cfg.get("kms_key_arn")):
            issues.append("redis_enterprise_cloud_configuration missing kms_key_arn")
    else:
        issues.append("unrecognized or missing vector storage configuration block")

    if issues:
        return [_make_finding(INF_AWS_007, node, "; ".join(issues))]
    return []


def _eval_aws_008(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if not is_ai_iam_policy(node, graph):
        return []
    hits = find_wildcard_ai_statements(node, graph)
    if hits:
        return [_make_finding(INF_AWS_008, node, "; ".join(hits))]
    return []


def _bucket_matches_helper(bucket: ResourceNode, helper: ResourceNode) -> bool:
    bscope = str(bucket.metadata.get("scope", "."))
    hscope = str(helper.metadata.get("scope", "."))
    if bscope != hscope:
        return False
    if bucket.address in helper.references:
        return True
    bname = as_str(bucket.attributes.get("bucket")) or bucket.name
    hbucket = as_str(helper.attributes.get("bucket")) or ""
    return bool(bname and hbucket == bname)


def _eval_aws_009(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    bname = as_str(node.attributes.get("bucket")) or node.name
    is_ai_bucket = is_ai_named(bname) or is_ai_named(node.name)
    if not is_ai_bucket:
        for edge in graph.incoming(node.id):
            src = graph.nodes.get(edge.source_id)
            if src is not None and src.resource_type.startswith(
                ("aws_sagemaker_", "aws_bedrock", "aws_iam_")
            ):
                is_ai_bucket = True
                break
    if not is_ai_bucket:
        return []

    issues: list[str] = []
    # Check public access block (all 4 flags must be true).
    pabs = [
        p
        for p in graph.get_by_type("aws_s3_bucket_public_access_block")
        if _bucket_matches_helper(node, p)
    ]
    if not pabs:
        issues.append("missing aws_s3_bucket_public_access_block")
    else:
        required_flags = (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        )
        all_ok = any(
            all(as_bool(p.attributes.get(flag), default=False) is True for flag in required_flags)
            for p in pabs
        )
        if not all_ok:
            issues.append("aws_s3_bucket_public_access_block does not enable all 4 flags")

    # Check KMS SSE configuration.
    has_kms_sse = False
    inline_sse = unwrap_single_block(node.attributes.get("server_side_encryption_configuration"))
    if inline_sse is not None and "kms" in str(inline_sse).lower():
        has_kms_sse = True
    if not has_kms_sse:
        for sse in graph.get_by_type("aws_s3_bucket_server_side_encryption_configuration"):
            if not _bucket_matches_helper(node, sse):
                continue
            rules = as_list(sse.attributes.get("rule"))
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                default_sse = unwrap_single_block(
                    rule.get("apply_server_side_encryption_by_default")
                )
                if default_sse is not None:
                    alg = (as_str(default_sse.get("sse_algorithm")) or "").lower()
                    if "kms" in alg:
                        has_kms_sse = True
                        break
    if not has_kms_sse:
        issues.append("missing KMS server_side_encryption_configuration")

    if issues:
        return [_make_finding(INF_AWS_009, node, "; ".join(issues))]
    return []


def _eval_aws_010(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if not unwrap_single_block(node.attributes.get("sensitive_information_policy_config")):
        issues.append("missing sensitive_information_policy_config (PII redaction)")
    if not unwrap_single_block(node.attributes.get("content_policy_config")):
        issues.append("missing content_policy_config (prompt-attack/content filters)")
    if issues:
        return [_make_finding(INF_AWS_010, node, "; ".join(issues))]
    return []


_UNSAFE_LIFECYCLE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("curl piped to shell", re.compile(r"curl\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE)),
    ("wget piped to shell", re.compile(r"wget\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE)),
    ("pip install over plaintext HTTP", re.compile(r"pip3?\s+install\b[^\n]*http://", re.IGNORECASE)),
    ("world-writable chmod 777", re.compile(r"\bchmod\s+(?:-R\s+)?777\b", re.IGNORECASE)),
]


def _decode_maybe_base64(text: str) -> str:
    stripped = text.strip()
    if "\n" in stripped or " " in stripped or len(stripped) < 16:
        return stripped
    try:
        decoded = base64.b64decode(stripped, validate=True).decode("utf-8", errors="ignore")
        if decoded and any(ch.isalpha() for ch in decoded):
            return decoded
    except Exception:
        pass
    return stripped


def _eval_aws_011(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    scripts: list[str] = []
    for key in ("on_create", "on_start"):
        raw = as_str(node.attributes.get(key))
        if raw:
            scripts.append(_decode_maybe_base64(raw))
    issues: list[str] = []
    for script in scripts:
        for label, pat in _UNSAFE_LIFECYCLE_PATTERNS:
            if pat.search(script) and label not in issues:
                issues.append(label)
    if issues:
        return [_make_finding(INF_AWS_011, node, "; ".join(issues))]
    return []


def _eval_aws_012(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    if not as_str(node.attributes.get("custom_model_kms_key_id")):
        issues.append("missing custom_model_kms_key_id")
    if unwrap_single_block(node.attributes.get("vpc_config")) is None:
        issues.append("missing vpc_config")
    if issues:
        return [_make_finding(INF_AWS_012, node, "; ".join(issues))]
    return []


def _eval_aws_013(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    if node.resource_type == "aws_sagemaker_model":
        if as_bool(node.attributes.get("enable_network_isolation"), default=False) is not True:
            return [
                _make_finding(
                    INF_AWS_013,
                    node,
                    "enable_network_isolation is false or omitted on SageMaker model",
                )
            ]
        return []

    issues: list[str] = []
    online = unwrap_single_block(node.attributes.get("online_store_config"))
    if online is not None:
        sec = unwrap_single_block(online.get("security_config"))
        if sec is None or not as_str(sec.get("kms_key_id")):
            issues.append("online_store_config missing security_config.kms_key_id")
    offline = unwrap_single_block(node.attributes.get("offline_store_config"))
    if offline is not None:
        s3 = unwrap_single_block(offline.get("s3_storage_config"))
        if s3 is None or not as_str(s3.get("kms_key_id")):
            issues.append("offline_store_config missing s3_storage_config.kms_key_id")
    if issues:
        return [_make_finding(INF_AWS_013, node, "; ".join(issues))]
    return []


def register_aws_ai_rules(registry: RuleRegistry) -> None:
    """Register all AWS AI infrastructure rules (INF-AWS-001 .. INF-AWS-013)."""
    registry.register_rule(INF_AWS_001, _eval_aws_001)
    registry.register_rule(INF_AWS_002, _eval_aws_002)
    registry.register_rule(INF_AWS_003, _eval_aws_003)
    registry.register_rule(INF_AWS_004, _eval_aws_004)
    registry.register_rule(INF_AWS_005, _eval_aws_005)
    registry.register_rule(INF_AWS_006, _eval_aws_006)
    registry.register_rule(INF_AWS_007, _eval_aws_007)
    registry.register_rule(INF_AWS_008, _eval_aws_008)
    registry.register_rule(INF_AWS_009, _eval_aws_009)
    registry.register_rule(INF_AWS_010, _eval_aws_010)
    registry.register_rule(INF_AWS_011, _eval_aws_011)
    registry.register_rule(INF_AWS_012, _eval_aws_012)
    registry.register_rule(INF_AWS_013, _eval_aws_013)
