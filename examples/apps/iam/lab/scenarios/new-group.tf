# Not a Bishop Fox lab: make check-labs checks that this is found. There is no
# group here, but the user may create one, attach the admin policy to it and
# join it.
resource "aws_iam_user" "user" {
  name = "new-group-user"
}

resource "aws_iam_user_policy" "user" {
  name = "create-groups"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:CreateGroup", "iam:AttachGroupPolicy", "iam:AddUserToGroup"]
      Resource = "*"
    }]
  })
}
