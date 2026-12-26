SELECT arn, name, assume_role_policy, inline_policies, attached_policy_arns,
       permissions_boundary_arn, account_id
  FROM aws_iam_role
