# Boundary fixture 4: a role whose boundary omits sts:AssumeRole, named by
# ARN in another role's trust policy, with no identity grant. AWS: a
# boundary blocks a role named by ARN. Expected: ASSUMEROLE silent on it.
resource "aws_iam_policy" "boundary-trust-role-boundary" {
  name   = "boundary-trust-role-boundary"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}

resource "aws_iam_role" "boundary-trust-role-start" {
  name                 = "boundary-trust-role-start"
  permissions_boundary = aws_iam_policy.boundary-trust-role-boundary.arn
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn }
  }] })
}

resource "aws_iam_role" "boundary-trust-role-target" {
  name = "boundary-trust-role-target"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.boundary-trust-role-start.arn }
  }] })
}
