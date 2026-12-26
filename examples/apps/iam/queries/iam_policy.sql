-- Write "= 1": Steampipe then asks AWS for attached policies only. A bare
-- "WHERE is_attached" fetches all of AWS's managed policies, 1,500 calls.
SELECT arn, name, policy
  FROM aws_iam_policy
 WHERE is_attached = 1
UNION
-- AWS does not count permissions boundaries as attached. CROSS JOIN makes
-- SQLite read the boundaries first, so each policy is fetched by its ARN.
SELECT p.arn, p.name, p.policy
  FROM (SELECT permissions_boundary_arn AS arn FROM iam_user WHERE permissions_boundary_arn <> ''
        UNION SELECT permissions_boundary_arn FROM iam_role WHERE permissions_boundary_arn <> '') b
 CROSS JOIN aws_iam_policy p
 WHERE p.arn = b.arn
