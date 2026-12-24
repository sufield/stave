# Boundary fixture 2: identity policy and boundary both allow
# iam:CreateAccessKey. Expected: CREATEACCESSKEY fires.
resource "aws_iam_policy" "boundary-allows-keys" {
  name   = "boundary-allows-keys"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "iam:CreateAccessKey", Resource = "*" }] })
}

resource "aws_iam_policy" "boundary-allows-boundary" {
  name   = "boundary-allows-boundary"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:CreateAccessKey", "s3:GetObject"], Resource = "*" }] })
}

resource "aws_iam_user" "boundary-allows-user" {
  name                 = "boundary-allows-user"
  permissions_boundary = aws_iam_policy.boundary-allows-boundary.arn
}

resource "aws_iam_user_policy_attachment" "boundary-allows-user-keys" {
  user       = aws_iam_user.boundary-allows-user.name
  policy_arn = aws_iam_policy.boundary-allows-keys.arn
}
