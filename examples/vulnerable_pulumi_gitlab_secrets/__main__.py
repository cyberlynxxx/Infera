"""Intentionally vulnerable Pulumi Python AI infrastructure."""

import pulumi_aws as aws

notebook = aws.sagemaker.NotebookInstance(
    "rag-workbench",
    instance_type="ml.t3.medium",
    role_arn="arn:aws:iam::123456789012:role/ml-role",
    direct_internet_access="Enabled",
)

model_bucket = aws.s3.Bucket(
    "model-artifacts-public",
    acl="public-read",
)
