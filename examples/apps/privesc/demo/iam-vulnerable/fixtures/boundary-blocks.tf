# Boundary fixture 1: the identity policy allows iam:CreateAccessKey, the
# permissions boundary does not. Expected: CREATEACCESSKEY silent.
resource "aws_iam_policy" "boundary-blocks-keys" {
  name   = "boundary-blocks-keys"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "iam:CreateAccessKey", Resource = "*" }] })
}

resource "aws_iam_policy" "boundary-blocks-boundary" {
  name   = "boundary-blocks-boundary"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}

resource "aws_iam_user" "boundary-blocks-user" {
  name                 = "boundary-blocks-user"
  permissions_boundary = aws_iam_policy.boundary-blocks-boundary.arn
}

resource "aws_iam_user_policy_attachment" "boundary-blocks-user-keys" {
  user       = aws_iam_user.boundary-blocks-user.name
  policy_arn = aws_iam_policy.boundary-blocks-keys.arn
}
