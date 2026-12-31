# Not a Bishop Fox file: lab/labs.go adds it to privesc9 and privesc12, whose user
# may change any role but can't use one. A role without permissions that the lab's
# user can assume: a policy on it gives the user everything that the policy allows.
resource "aws_iam_role" "usable" {
  name = "usable-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = local.user } }]
  })
}
