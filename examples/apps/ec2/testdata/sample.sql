-- One made-up account, loaded after schema.sql. i-bad has a public IP, still
-- allows IMDSv1 and has a role. i-good is private and requires tokens.
INSERT INTO _snapshot_meta VALUES ('2026-12-21T09:00:00Z', '111122223333', 'sample', 1);

INSERT INTO ec2_instance VALUES
  ('i-bad', 'arn:aws:ec2:us-east-1:111122223333:instance/i-bad', '111122223333', 'us-east-1', 'running', '203.0.113.10',
   '[{"NetworkInterfaceId":"eni-1","Association":{"PublicIp":"203.0.113.10"}}]',
   '{"HttpEndpoint":"enabled","HttpTokens":"optional","HttpPutResponseHopLimit":1}',
   'arn:aws:iam::111122223333:instance-profile/web'),
  ('i-good', 'arn:aws:ec2:us-east-1:111122223333:instance/i-good', '111122223333', 'us-east-1', 'running', NULL,
   '[{"NetworkInterfaceId":"eni-2"}]',
   '{"HttpEndpoint":"enabled","HttpTokens":"required","HttpPutResponseHopLimit":1}', NULL);
