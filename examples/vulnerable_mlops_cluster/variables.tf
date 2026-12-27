variable "env" {
  type    = string
  default = "dev"
}

variable "is_prod" {
  type    = bool
  default = false
}

variable "notebook_instance_type" {
  type    = string
  default = "ml.t3.medium"
}
