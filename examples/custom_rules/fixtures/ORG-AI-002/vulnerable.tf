resource "aws_sagemaker_notebook_instance" "untagged_nb" {
  name          = "untagged-nb"
  role_arn      = "arn:aws:iam::123456789012:role/ml"
  instance_type = "ml.t3.medium"
}
