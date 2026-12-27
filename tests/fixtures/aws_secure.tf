resource "aws_kms_key" "ml_key" {
  description = "CMK for ML workloads"
}

resource "aws_s3_bucket" "rag_data" {
  bucket = "secure-rag-data"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "rag_sse" {
  bucket = aws_s3_bucket.rag_data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.ml_key.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "rag_pab" {
  bucket                  = aws_s3_bucket.rag_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_bedrock_guardrail" "secure_guardrail" {
  name                      = "secure-guardrail"
  blocked_input_messaging   = "Blocked input"
  blocked_outputs_messaging = "Blocked output"
  sensitive_information_policy_config {
    pii_entities_config {
      action = "ANONYMIZE"
      type   = "EMAIL"
    }
  }
  content_policy_config {
    filters_config {
      input_strength  = "HIGH"
      output_strength = "HIGH"
      type            = "PROMPT_ATTACK"
    }
  }
}

resource "aws_iam_role" "sagemaker_exec" {
  name = "sagemaker-secure-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "sagemaker.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "sagemaker_least_priv" {
  name = "sagemaker-least-priv"
  role = aws_iam_role.sagemaker_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.rag_data.arn, "${aws_s3_bucket.rag_data.arn}/*"]
    }]
  })
}

resource "aws_sagemaker_notebook_instance" "secure_nb" {
  name                   = "secure-ml-notebook"
  instance_type          = "ml.t3.medium"
  role_arn               = aws_iam_role.sagemaker_exec.arn
  direct_internet_access = "Disabled"
  root_access            = "Disabled"
  kms_key_id             = aws_kms_key.ml_key.arn
  subnet_id              = aws_subnet.private_ml.id
  security_groups        = [aws_security_group.sagemaker.id]
}

resource "aws_sagemaker_domain" "secure_domain" {
  domain_name = "secure-studio-domain"
  auth_mode   = "SSO"
  kms_key_id  = aws_kms_key.ml_key.arn
  vpc_id      = aws_vpc.ml.id
  subnet_ids  = [aws_subnet.private_ml.id]
}

resource "aws_sagemaker_endpoint_configuration" "secure_ep" {
  name        = "secure-endpoint-config"
  kms_key_arn = aws_kms_key.ml_key.arn
  production_variants {
    variant_name           = "primary"
    model_name             = "llm-model"
    initial_instance_count = 1
    instance_type          = "ml.g5.xlarge"
  }
  data_capture_config {
    enable_capture              = true
    kms_key_id                  = aws_kms_key.ml_key.arn
    initial_sampling_percentage = 20
    destination_s3_uri          = "s3://${aws_s3_bucket.rag_data.bucket}/capture"
  }
}

resource "aws_bedrock_model_invocation_logging_configuration" "secure_log" {
  logging_config {
    text_data_delivery_enabled  = true
    image_data_delivery_enabled = false
    s3_config {
      bucket_name = aws_s3_bucket.rag_data.id
      kms_key_id  = aws_kms_key.ml_key.arn
    }
  }
}

resource "aws_bedrockagent_agent" "secure_agent" {
  agent_name              = "secure-support-agent"
  agent_resource_role_arn = aws_iam_role.sagemaker_exec.arn
  foundation_model        = "anthropic.claude-3-sonnet-20240229-v1:0"
  guardrail_configuration {
    guardrail_identifier = "gr-123456"
    guardrail_version    = "1"
  }
}

resource "aws_opensearchserverless_collection" "rag_vec" {
  name = "secure-rag-vectors"
  type = "VECTORSEARCH"
}

resource "aws_opensearchserverless_security_policy" "rag_net" {
  name = "secure-rag-net-policy"
  type = "network"
  policy = jsonencode({
    Rules           = [{ ResourceType = "collection", Resource = ["collection/secure-rag-vectors"] }]
    AllowFromPublic = false
    SourceVPCEs     = ["vpce-0123456789abcdef0"]
  })
}

resource "aws_opensearchserverless_security_policy" "rag_enc" {
  name = "secure-rag-enc-policy"
  type = "encryption"
  policy = jsonencode({
    Rules       = [{ ResourceType = "collection", Resource = ["collection/secure-rag-vectors"] }]
    AWSOwnedKey = false
    KmsARN      = aws_kms_key.ml_key.arn
  })
}

resource "aws_bedrockagent_knowledge_base" "secure_kb" {
  name     = "secure-rag-kb"
  role_arn = aws_iam_role.sagemaker_exec.arn
  storage_configuration {
    type = "OPENSEARCH_SERVERLESS"
    opensearch_serverless_configuration {
      collection_arn    = aws_opensearchserverless_collection.rag_vec.arn
      vector_index_name = "rag-index"
      kms_key_arn       = aws_kms_key.ml_key.arn
    }
  }
}
