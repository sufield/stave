# Not a Bishop Fox lab: make check-labs uses it to cut five lists off after
# their first page. Each user has one way to become admin, and it is the
# "opens" item of one of those lists; "safe" is on the first page.
locals {
  policy = { for name, action in { safe = "s3:ListBucket", opens = "iam:CreateAccessKey" } : name => jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = action, Resource = "*" }]
  }) }
}

resource "aws_iam_user" "user" {
  for_each = toset(["groups", "inline", "attached", "group-inline", "group-attached"])
  name     = "cut-lists-${each.key}"
}

resource "aws_iam_policy" "policy" {
  for_each = local.policy
  name     = "cut-lists-${each.key}"
  policy   = each.value
}

# ListGroupsForUser
resource "aws_iam_group" "one" {
  for_each = local.policy
  name     = "cut-lists-${each.key}"
}

resource "aws_iam_group_policy" "one" {
  for_each = local.policy
  name     = each.key
  group    = aws_iam_group.one[each.key].name
  policy   = each.value
}

resource "aws_iam_user_group_membership" "groups" {
  user   = aws_iam_user.user["groups"].name
  groups = [for g in aws_iam_group.one : g.name]
}

# ListUserPolicies
resource "aws_iam_user_policy" "inline" {
  for_each = local.policy
  name     = each.key
  user     = aws_iam_user.user["inline"].name
  policy   = each.value
}

# ListAttachedUserPolicies
resource "aws_iam_user_policy_attachment" "attached" {
  for_each   = local.policy
  user       = aws_iam_user.user["attached"].name
  policy_arn = aws_iam_policy.policy[each.key].arn
}

# ListGroupPolicies and ListAttachedGroupPolicies
resource "aws_iam_group" "both" {
  for_each = toset(["group-inline", "group-attached"])
  name     = "cut-lists-${each.key}"
}

resource "aws_iam_user_group_membership" "both" {
  for_each = aws_iam_group.both
  user     = aws_iam_user.user[each.key].name
  groups   = [each.value.name]
}

resource "aws_iam_group_policy" "both" {
  for_each = local.policy
  name     = each.key
  group    = aws_iam_group.both["group-inline"].name
  policy   = each.value
}

resource "aws_iam_group_policy_attachment" "both" {
  for_each   = local.policy
  group      = aws_iam_group.both["group-attached"].name
  policy_arn = aws_iam_policy.policy[each.key].arn
}
