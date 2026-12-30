resource "aws_sagemaker_notebook_instance" "tagged_nb" {
  name          = "tagged-nb"
  role_arn      = "arn:aws:iam::123456789012:role/ml"
  instance_type = "ml.t3.medium"
  tags = {
    CostCenter = "AI-PLATFORM-101"
    Owner      = "ml-security@company.example"
  }
}
