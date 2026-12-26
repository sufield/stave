variable "endpoint" {
  type = string
}

variable "aws_assume_role_arn" {
  type = string
}

# IAM_REGION in pipeline.env, passed by lab/deploy.go.
variable "region" {
  type = string
}
