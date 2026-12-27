resource "aws_instance" "agent_runtime" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "m6i.large"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  tags = {
    Name = "agent-ssrf-runtime"
    Role = "ai-agent"
  }
}
