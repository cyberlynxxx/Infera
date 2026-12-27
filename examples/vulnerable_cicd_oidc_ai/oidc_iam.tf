resource "aws_iam_role" "github_ai_deployer" {
  name = "github-ai-deployer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:cyberlynxxx/*"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "github_ai_deployer_policy" {
  name = "github-ai-deployer-policy"
  role = aws_iam_role.github_ai_deployer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "bedrock:*"]
      Resource = "*"
    }]
  })
}
