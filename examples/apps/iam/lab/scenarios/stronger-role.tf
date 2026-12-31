# Not a Bishop Fox file: lab/labs.go adds it to the labs whose user needs a
# stronger role and has none. An admin role that one service can use: the lab's
# own, or in privesc14 any, as long as the user can't use the role yet.
resource "aws_iam_role" "stronger" {
  name = "stronger-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = local.service } }]
  })
}

resource "aws_iam_role_policy" "stronger" {
  name = "admin"
  role = aws_iam_role.stronger.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
