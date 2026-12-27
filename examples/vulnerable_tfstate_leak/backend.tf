terraform {
  backend "s3" {
    bucket  = "acme-unencrypted-tfstate"
    key     = "ai/terraform.tfstate"
    region  = "us-east-1"
    encrypt = false
  }
}
