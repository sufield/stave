-- Every instance: no WHERE. Steampipe drops rows without an error for
-- IN (...) and OR filters.
SELECT instance_id, arn, account_id, region, instance_state, public_ip_address,
       network_interfaces, metadata_options, iam_instance_profile_arn
  FROM aws_ec2_instance
