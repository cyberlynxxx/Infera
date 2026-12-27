locals {
  rag_bucket_name = "${var.env}-mlops-rag-artifacts"
}

resource "aws_s3_bucket" "mlops_rag" {
  bucket = local.rag_bucket_name
}

resource "aws_sagemaker_notebook_instance" "locked_nb" {
  name                   = "${var.env}-locked-nb"
  instance_type          = var.notebook_instance_type
  role_arn               = aws_iam_role.mlops_nb_role.arn
  direct_internet_access = var.is_prod ? "Disabled" : "Enabled"
  root_access            = "Disabled"
  kms_key_id             = "arn:aws:kms:us-east-1:123456789012:key/1234"
  subnet_id              = "subnet-0123456789abcdef0"
}

resource "aws_iam_role" "mlops_nb_role" {
  name = "mlops-nb-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "sagemaker.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_bedrock_guardrail" "weak_guardrail" {
  name                      = "${var.env}-weak-guardrail"
  blocked_input_messaging   = "Blocked input"
  blocked_outputs_messaging = "Blocked output"
}
