resource "aws_sagemaker_notebook_instance" "rag_workbench" {
  name          = "enterprise-rag-workbench"
  instance_type = "ml.t3.large"
  role_arn      = aws_iam_role.sagemaker_rag_role.arn
}

resource "aws_sagemaker_endpoint_configuration" "rag_endpoint" {
  name = "enterprise-rag-endpoint"
  production_variants {
    variant_name           = "primary"
    model_name             = "enterprise-llm"
    initial_instance_count = 1
    instance_type          = "ml.g5.2xlarge"
  }
  data_capture_config {
    enable_capture              = true
    initial_sampling_percentage = 25
    destination_s3_uri          = "s3://${aws_s3_bucket.rag_corpus.bucket}/capture"
  }
}

resource "aws_bedrock_model_invocation_logging_configuration" "bedrock_logs" {
  logging_config {
    text_data_delivery_enabled  = true
    image_data_delivery_enabled = false
    s3_config {
      bucket_name = aws_s3_bucket.rag_corpus.id
    }
  }
}

resource "aws_bedrockagent_agent" "rag_assistant" {
  agent_name              = "enterprise-rag-assistant"
  agent_resource_role_arn = aws_iam_role.bedrock_agent_role.arn
  foundation_model        = "anthropic.claude-3-sonnet-20240229-v1:0"
  instruction             = "Query internal knowledge base and invoke billing tools."
}

resource "aws_bedrockagent_knowledge_base" "rag_kb" {
  name     = "enterprise-rag-kb"
  role_arn = aws_iam_role.bedrock_agent_role.arn
  storage_configuration {
    type = "OPENSEARCH_SERVERLESS"
    opensearch_serverless_configuration {
      collection_arn    = aws_opensearchserverless_collection.rag_vectors.arn
      vector_index_name = "enterprise-rag-index"
    }
  }
}
