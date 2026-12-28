# Not a Bishop Fox lab: make check-labs uses it to check that every permissions
# boundary is collected. Every user and role may create access keys; only the
# boundary decides. The "open" ones allow it, the "blocked" ones don't.
locals {
  boundary = { for name, action in { one = "iam:*", two = "iam:CreateAccessKey", three = "s3:*" } : name =>
    jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = action, Resource = "*" }]
  }) }
  user = { open-one = "one", open-two = "two", blocked-three = "three", blocked-aws = "aws" }
  role = { open-one = "one", open-two = "two", blocked-three = "three", blocked-aws = "aws" }
  arn  = merge({ for name, p in aws_iam_policy.boundary : name => p.arn }, { aws = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess" })
}

resource "aws_iam_policy" "boundary" {
  for_each = local.boundary
  name     = "boundaries-${each.key}"
  policy   = each.value
}

resource "aws_iam_user" "user" {
  for_each             = local.user
  name                 = "boundaries-${each.key}"
  permissions_boundary = local.arn[each.value]
}

resource "aws_iam_user_policy" "user" {
  for_each = local.user
  name     = "create-keys"
  user     = aws_iam_user.user[each.key].name
  policy   = local.boundary.two
}

resource "aws_iam_role" "role" {
  for_each             = local.role
  name                 = "boundaries-${each.key}"
  permissions_boundary = local.arn[each.value]
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn } }]
  })
}

resource "aws_iam_role_policy" "role" {
  for_each = local.role
  name     = "create-keys"
  role     = aws_iam_role.role[each.key].name
  policy   = local.boundary.two
}
