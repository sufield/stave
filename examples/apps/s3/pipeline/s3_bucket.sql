-- Every bucket, in every region: no WHERE. Steampipe drops rows without an
-- error for IN (...) and OR filters.
SELECT name, arn, account_id, region, block_public_acls, block_public_policy,
       ignore_public_acls, restrict_public_buckets, object_ownership_controls,
       acl, policy
  FROM aws_s3_bucket
