# The AWS emulator only. Keys and the CA come from files the emulator writes;
# the program passes their paths and removes every other AWS_ variable.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }
}

variable "endpoint" {
  type = string
}

# EC2_REGION in pipeline.env, passed by lab/deploy.go.
variable "region" {
  type = string
}

provider "aws" {
  region                  = var.region
  skip_metadata_api_check = true
  endpoints {
    ec2 = var.endpoint
    iam = var.endpoint
    sts = var.endpoint
  }
}
