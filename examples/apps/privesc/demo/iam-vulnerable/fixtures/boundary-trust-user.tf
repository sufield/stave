# Boundary fixture 3: a user whose boundary omits sts:AssumeRole, named by
# ARN in a role's trust policy, with no identity grant. AWS: a boundary does
# not block a user named by ARN. Expected: ASSUMEROLE fires on the user.
resource "aws_iam_policy" "boundary-trust-user-boundary" {
  name   = "boundary-trust-user-boundary"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}

resource "aws_iam_user" "boundary-trust-user-user" {
  name                 = "boundary-trust-user-user"
  permissions_boundary = aws_iam_policy.boundary-trust-user-boundary.arn
}

resource "aws_iam_role" "boundary-trust-user-target" {
  name = "boundary-trust-user-target"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_user.boundary-trust-user-user.arn }
  }] })
}
