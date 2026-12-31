# Not a Bishop Fox lab: make check-labs and make demo LAB=own-deny use it. A Deny
# keeps the user from creating access keys, but it is in the user's own inline
# policy, and the user may delete that. Then they can create a key for an admin.
resource "aws_iam_user" "user" {
  name = "own-deny-user"
}

resource "aws_iam_user_policy" "allow" {
  name = "allow"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:CreateAccess*", Resource = "*" },
      { Effect = "Allow", Action = "iam:DeleteUserPolicy", Resource = aws_iam_user.user.arn },
    ]
  })
}

resource "aws_iam_user_policy" "deny" {
  name = "no-keys"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "iam:CreateAccessKey", Resource = "*" }]
  })
}
