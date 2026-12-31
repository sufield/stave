# Not a Bishop Fox lab: make check-labs checks that nothing is found here. The
# user may create a function that runs as any role, and call it, but the only
# role that Lambda can use has no policies, so there is nothing to gain.
resource "aws_iam_user" "user" {
  name = "harmless-role-user"
}

resource "aws_iam_user_policy" "user" {
  name = "create-functions"
  user = aws_iam_user.user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "lambda" {
  name = "harmless-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}
