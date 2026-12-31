# Not a Bishop Fox lab: make check-labs checks that this is found. No role here
# is one that the user can use, but they may create one that trusts them, attach
# the admin policy to it and assume it.
resource "aws_iam_user" "user" {
  name = "new-role-user"
}

resource "aws_iam_user_policy" "user" {
  name = "create-roles"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:CreateRole", "iam:AttachRolePolicy"]
      Resource = "*"
    }]
  })
}
