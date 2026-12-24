# Lateral fixture (pathfinding iam-018): a role and a user whose policy lets them change
# another user's permissions and create that user's access key. Expected:
# CTL.IAM.ESCALATE.PUTUSERPOLICY.ACCESSKEY.001 fires on both; the victim user is silent.
resource "aws_iam_policy" "lateral-put" {
  name   = "lateral-put"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:PutUserPolicy", "iam:CreateAccessKey"], Resource = "*" }] })
}

resource "aws_iam_user" "lateral-put-victim" {
  name = "lateral-put-victim"
}

resource "aws_iam_user" "lateral-put-user" {
  name = "lateral-put-user"
}

resource "aws_iam_user_policy_attachment" "lateral-put-user" {
  user       = aws_iam_user.lateral-put-user.name
  policy_arn = aws_iam_policy.lateral-put.arn
}

resource "aws_iam_role" "lateral-put-role" {
  name = "lateral-put-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn }
  }] })
}

resource "aws_iam_role_policy_attachment" "lateral-put-role" {
  role       = aws_iam_role.lateral-put-role.name
  policy_arn = aws_iam_policy.lateral-put.arn
}
