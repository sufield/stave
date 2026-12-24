# Lateral fixture (pathfinding iam-015): a role and a user whose policy lets them change
# another user's permissions and create that user's access key. Expected:
# CTL.IAM.ESCALATE.ATTACHUSERPOLICY.ACCESSKEY.001 fires on both; the victim user is silent.
resource "aws_iam_policy" "lateral-attach" {
  name   = "lateral-attach"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:AttachUserPolicy", "iam:CreateAccessKey"], Resource = "*" }] })
}

resource "aws_iam_user" "lateral-attach-victim" {
  name = "lateral-attach-victim"
}

resource "aws_iam_user" "lateral-attach-user" {
  name = "lateral-attach-user"
}

resource "aws_iam_user_policy_attachment" "lateral-attach-user" {
  user       = aws_iam_user.lateral-attach-user.name
  policy_arn = aws_iam_policy.lateral-attach.arn
}

resource "aws_iam_role" "lateral-attach-role" {
  name = "lateral-attach-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.aws_assume_role_arn }
  }] })
}

resource "aws_iam_role_policy_attachment" "lateral-attach-role" {
  role       = aws_iam_role.lateral-attach-role.name
  policy_arn = aws_iam_policy.lateral-attach.arn
}
