# One instance to find and one to leave alone. Deliberately vulnerable: never
# apply this to a real AWS account.

resource "aws_iam_role" "web" {
  name = "ec2-app-web"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_instance_profile" "web" {
  name = "ec2-app-web"
  role = aws_iam_role.web.name
}

data "aws_subnets" "default" {
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

# Public, has a role, and still answers IMDSv1.
resource "aws_instance" "public" {
  ami                         = "ami-00000000000000001"
  instance_type               = "t3.micro"
  subnet_id                   = data.aws_subnets.default.ids[0]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.web.name
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
  tags = { Name = "ec2-app-public" }
}

# Private, and requires tokens.
resource "aws_instance" "private" {
  ami           = "ami-00000000000000001"
  instance_type = "t3.micro"
  # Without subnet_id the provider never turns the public IP off.
  subnet_id                   = data.aws_subnets.default.ids[0]
  associate_public_ip_address = false
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  tags = { Name = "ec2-app-private" }
}
