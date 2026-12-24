# Lateral fixture, negative: a role that may attach policies only to user a
# and create access keys only for user b. No single user can be both
# changed and logged in as. Expected: ATTACHUSERPOLICY.ACCESSKEY silent.
resource "aws_iam_user" "lateral-split-a" {
  name = "lateral-split-a"
}

resource "aws_iam_user" "lateral-split-b" {
  name = "lateral-split-b"
}

resource "aws_iam_policy" "lateral-split" {
  name = "lateral-split"
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = "iam:AttachUserPolicy", Resource = aws_iam_user.lateral-split-a.arn },
    { Effect = "Allow", Action = "iam:CreateAccessKey", Resource = aws_iam_user.lateral-split-b.arn },
  ] })
}

resource "aws_iam_role" "lateral-split-role" {
  name = "lateral-split-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn }
  }] })
}

resource "aws_iam_role_policy_attachment" "lateral-split-role" {
  role       = aws_iam_role.lateral-split-role.name
  policy_arn = aws_iam_policy.lateral-split.arn
}
