resource "aws_instance" "xfl_worker" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.medium"
}
