resource "aws_iam_role" "nb_role" {
  name               = "nb-role"
  assume_role_policy = "{}"
}

resource "aws_s3_bucket" "rag_data" {
  bucket = "org-rag-data"
}

resource "aws_sagemaker_notebook_instance" "priv_nb" {
  name                   = "priv-nb"
  role_arn               = aws_iam_role.nb_role.arn
  instance_type          = "ml.t3.medium"
  direct_internet_access = "Disabled"
}
