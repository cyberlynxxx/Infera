resource "aws_iam_role" "c2c_esc_role" {
  name = "sagemaker-c2c-esc-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "arn:aws:iam::111122223333:root" }
    }]
  })
}

resource "aws_iam_role_policy" "c2c_esc_policy" {
  name = "c2c-esc-policy"
  role = aws_iam_role.c2c_esc_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "iam:PassRole",
        "sagemaker:CreateNotebookInstance",
        "iam:PutRolePolicy",
        "sts:AssumeRole"
      ]
      Resource = "*"
    }]
  })
}

resource "google_service_account" "vertex_c2c_sa" {
  account_id = "vertex-c2c-sa"
}

resource "google_project_iam_member" "vertex_c2c_owner" {
  project = "demo-ai-project"
  role    = "roles/owner"
  member  = "serviceAccount:${google_service_account.vertex_c2c_sa.email}"
}
