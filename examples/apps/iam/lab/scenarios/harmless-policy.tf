# Not a Bishop Fox lab: make check-labs checks that nothing is found here. The
# user may attach and write policies on any role, but can't use one: only the
# emulator's own admin can assume the only role, so there is nothing to gain.
resource "aws_iam_user" "user" {
  name = "harmless-policy-user"
}

resource "aws_iam_user_policy" "user" {
  name = "change-roles"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:AttachRolePolicy", "iam:PutRolePolicy"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "role" {
  name = "harmless-policy-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn } }]
  })
}
