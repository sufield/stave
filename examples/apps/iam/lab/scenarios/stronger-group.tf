# Not a Bishop Fox file: lab/labs.go adds it to privesc13, whose user has no
# stronger group to join. An admin group without members.
resource "aws_iam_group" "stronger" {
  name = "stronger-group"
}

resource "aws_iam_group_policy" "stronger" {
  name  = "admin"
  group = aws_iam_group.stronger.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
