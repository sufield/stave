# Not a Bishop Fox lab: make check-labs checks that nothing is found here. The
# user may create an access key for anyone, but the only other user has no
# permissions, so there is nothing to gain. The Deny leaves out the emulator's
# own admin, which every lab has: a key for that one would be a real problem.
resource "aws_iam_user" "user" {
  name = "harmless-user"
}

resource "aws_iam_user_policy" "user" {
  name = "create-keys"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:CreateAccessKey", Resource = "*" },
      { Effect = "Deny", Action = "iam:CreateAccessKey", Resource = var.aws_assume_role_arn },
    ]
  })
}

resource "aws_iam_user" "other" {
  name = "harmless-user-other"
}
