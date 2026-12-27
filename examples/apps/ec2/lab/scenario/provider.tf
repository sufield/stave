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

# EC2_ACCOUNT in lab/lab.env, also passed by lab/deploy.go.
variable "account" {
  type = string
}

provider "aws" {
  region                  = var.region
  allowed_account_ids     = [var.account] # refuses any other account before it makes anything
  skip_metadata_api_check = true
  endpoints {
    ec2 = var.endpoint
    iam = var.endpoint
    sts = var.endpoint
  }
}
