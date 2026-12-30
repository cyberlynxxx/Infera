resource "aws_iam_role" "nb_role" {
  name               = "nb-role"
  assume_role_policy = "{}"
}

resource "aws_s3_bucket" "rag_data" {
  bucket = "org-rag-data"
}

resource "aws_iam_role_policy" "nb_policy" {
  name = "nb-policy"
  role = aws_iam_role.nb_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${aws_s3_bucket.rag_data.arn}/*"
    }]
  })
}

resource "aws_sagemaker_notebook_instance" "pub_nb" {
  name                   = "pub-nb"
  role_arn               = aws_iam_role.nb_role.arn
  instance_type          = "ml.t3.medium"
  direct_internet_access = "Enabled"
}
