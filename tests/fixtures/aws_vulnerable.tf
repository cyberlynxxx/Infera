resource "aws_iam_role" "sagemaker_exec" {
  name = "sagemaker-rag-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "sagemaker.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "sagemaker_wildcard" {
  name = "sagemaker-wildcard-policy"
  role = aws_iam_role.sagemaker_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "bedrock:*", "iam:*"]
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket" "rag_data" {
  bucket = "prod-rag-training-data"
}

resource "aws_sagemaker_notebook_instance" "vuln_nb" {
  name          = "vuln-ml-notebook"
  instance_type = "ml.t3.medium"
  role_arn      = aws_iam_role.sagemaker_exec.arn
}

resource "aws_sagemaker_domain" "vuln_domain" {
  domain_name = "vuln-studio-domain"
  auth_mode   = "IAM"
}

resource "aws_sagemaker_endpoint_configuration" "vuln_ep" {
  name = "vuln-endpoint-config"
  production_variants {
    variant_name           = "primary"
    model_name             = "llm-model"
    initial_instance_count = 1
    instance_type          = "ml.g5.xlarge"
  }
  data_capture_config {
    enable_capture              = true
    initial_sampling_percentage = 50
    destination_s3_uri          = "s3://${aws_s3_bucket.rag_data.bucket}/capture"
  }
}

resource "aws_bedrock_model_invocation_logging_configuration" "vuln_log" {
  logging_config {
    text_data_delivery_enabled  = true
    image_data_delivery_enabled = true
    s3_config {
      bucket_name = aws_s3_bucket.rag_data.id
    }
  }
}

resource "aws_iam_role" "bedrock_agent_role" {
  name = "bedrock-agent-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "bedrock.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "bedrock_agent_tools" {
  name = "bedrock-agent-tools-policy"
  role = aws_iam_role.bedrock_agent_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["lambda:InvokeFunction", "s3:PutObject"]
      Resource = "*"
    }]
  })
}

resource "aws_bedrockagent_agent" "vuln_agent" {
  agent_name                  = "vuln-support-agent"
  agent_resource_role_arn     = aws_iam_role.bedrock_agent_role.arn
  foundation_model            = "anthropic.claude-3-sonnet-20240229-v1:0"
  instruction                 = "Answer customer questions."
}

resource "aws_opensearchserverless_collection" "rag_vec" {
  name = "rag-vectors"
  type = "VECTORSEARCH"
}

resource "aws_opensearchserverless_security_policy" "rag_net" {
  name = "rag-net-policy"
  type = "network"
  policy = jsonencode({
    Rules           = [{ ResourceType = "collection", Resource = ["collection/rag-vectors"] }]
    AllowFromPublic = true
  })
}

resource "aws_opensearchserverless_security_policy" "rag_enc" {
  name = "rag-enc-policy"
  type = "encryption"
  policy = jsonencode({
    Rules       = [{ ResourceType = "collection", Resource = ["collection/rag-vectors"] }]
    AWSOwnedKey = true
  })
}

resource "aws_bedrockagent_knowledge_base" "vuln_kb" {
  name     = "vuln-rag-kb"
  role_arn = aws_iam_role.bedrock_agent_role.arn
  knowledge_base_configuration {
    type = "VECTOR"
  }
  storage_configuration {
    type = "OPENSEARCH_SERVERLESS"
    opensearch_serverless_configuration {
      collection_arn    = aws_opensearchserverless_collection.rag_vec.arn
      vector_index_name = "rag-index"
    }
  }
}

resource "aws_bedrock_guardrail" "vuln_guardrail" {
  name                      = "vuln-guardrail"
  blocked_input_messaging   = "Blocked"
  blocked_outputs_messaging = "Blocked"
}
