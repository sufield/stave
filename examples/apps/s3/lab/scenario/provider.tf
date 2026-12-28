# The AWS emulator only. Keys and the CA come from files the emulator writes;
# the program passes their paths and removes every other AWS_ variable.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.24.0" # AWSGoat's own version
    }
  }
}

variable "endpoint" {
  type = string
}

# S3_REGION in pipeline.env, passed by lab/deploy.go.
variable "region" {
  type = string
}

# S3_ACCOUNT in lab/lab.env, also passed by lab/deploy.go.
variable "account" {
  type = string
}

provider "aws" {
  region                  = var.region
  allowed_account_ids     = [var.account] # refuses any other account before it makes anything
  skip_metadata_api_check = true
  s3_use_path_style       = true # the emulator is at an IP address
  # A service that is not listed here would be called at the real AWS, which
  # the lab's network can't reach.
  endpoints {
    s3  = var.endpoint
    sts = var.endpoint
  }
}

data "aws_caller_identity" "current" {}
