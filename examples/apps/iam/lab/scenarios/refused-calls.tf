# Not a Bishop Fox lab: make check-labs uses it to refuse each AWS call that
# reads an account. A user, a role and a group have every kind of access, so
# that every call is made.
locals {
  allow = { for name, action in { one = "s3:GetObject", two = "s3:ListBucket" } : name => jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = action, Resource = "*" }]
  }) }
}

resource "aws_iam_policy" "attached" {
  name   = "refused-calls-attached"
  policy = local.allow.one
}

resource "aws_iam_policy" "boundary" {
  name   = "refused-calls-boundary"
  policy = local.allow.two
}

resource "aws_iam_user" "user" {
  name                 = "refused-calls-user"
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_user_policy" "user" {
  name   = "inline"
  user   = aws_iam_user.user.name
  policy = local.allow.one
}

resource "aws_iam_user_policy_attachment" "user" {
  user       = aws_iam_user.user.name
  policy_arn = aws_iam_policy.attached.arn
}

resource "aws_iam_role" "role" {
  name                 = "refused-calls-role"
  permissions_boundary = aws_iam_policy.boundary.arn
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn } }]
  })
}

resource "aws_iam_role_policy" "role" {
  name   = "inline"
  role   = aws_iam_role.role.name
  policy = local.allow.one
}

resource "aws_iam_role_policy_attachment" "role" {
  role       = aws_iam_role.role.name
  policy_arn = aws_iam_policy.attached.arn
}

resource "aws_iam_group" "group" {
  name = "refused-calls-group"
}

resource "aws_iam_group_policy" "group" {
  name   = "inline"
  group  = aws_iam_group.group.name
  policy = local.allow.one
}

resource "aws_iam_group_policy_attachment" "group" {
  group      = aws_iam_group.group.name
  policy_arn = aws_iam_policy.attached.arn
}

resource "aws_iam_user_group_membership" "user" {
  user   = aws_iam_user.user.name
  groups = [aws_iam_group.group.name]
}
