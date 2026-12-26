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

provider "aws" {
  region                  = var.region
  skip_metadata_api_check = true
  endpoints {
    iam = var.endpoint
    sts = var.endpoint
  }
}
