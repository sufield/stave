# Provider for the AWS Emulator. Replaces the vendored main.tf, which targets
# a real account and points at ./modules/, absent from the vendored copy.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

# Keys and CA come from AWS_SHARED_CREDENTIALS_FILE and AWS_CA_BUNDLE (setup.sh).
provider "aws" {
  region                  = "us-east-1"
  skip_metadata_api_check = true
  endpoints {
    iam = "https://127.0.0.1:9297"
    sts = "https://127.0.0.1:9297"
  }
}
