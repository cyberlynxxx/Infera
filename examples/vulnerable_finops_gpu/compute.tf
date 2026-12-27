resource "aws_eks_node_group" "gpu_unbounded" {
  cluster_name    = "ai-cluster"
  node_group_name = "gpu-h100-pool"
  instance_types  = ["g5.xlarge"]
  scaling_config {
    desired_size = 1
    min_size     = 1
    max_size     = 128
  }
}

resource "aws_sagemaker_notebook_instance" "gpu_dev_nb" {
  name          = "finops-gpu-dev-nb"
  role_arn      = "arn:aws:iam::123456789012:role/ml-role"
  instance_type = "ml.g5.xlarge"
}

resource "aws_sagemaker_training_job" "unbounded_train" {
  name = "finops-llm-finetune"
}
