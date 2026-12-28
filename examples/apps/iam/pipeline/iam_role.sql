-- Steampipe ignores it when GetRole finds no such role, and gives NULL for the
-- boundary: "no limit". tags comes from the same call, and is NULL only then;
-- with no tags it is the text null. schema.sql refuses such a role.
SELECT arn, name, assume_role_policy, inline_policies, attached_policy_arns,
       permissions_boundary_arn, account_id, tags IS NOT NULL
  FROM aws_iam_role
