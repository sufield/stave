-- Write "= 1": Steampipe then asks AWS for attached policies only. A bare
-- "WHERE is_attached" fetches all of AWS's managed policies, 1,500 calls.
-- AWS does not count permissions boundaries as attached; addBoundaries in
-- utils/collect.go gets them.
SELECT arn, name, policy
  FROM aws_iam_policy
 WHERE is_attached = 1
