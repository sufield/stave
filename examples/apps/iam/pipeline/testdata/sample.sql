-- One made-up account, loaded after schema.sql. alice may create an access
-- key for any user, the admin included. bob may start a server with any role,
-- and EC2 can use one that is an admin.
INSERT INTO _snapshot_meta VALUES ('2026-12-21T09:00:00Z', '111122223333', 'sample', 2);

INSERT INTO iam_user (arn, name, "groups", attached_policy_arns, account_id) VALUES
  ('arn:aws:iam::111122223333:user/admin', 'admin', '[]', '["arn:aws:iam::aws:policy/AdministratorAccess"]', '111122223333'),
  ('arn:aws:iam::111122223333:user/alice', 'alice', '[]', '["arn:aws:iam::111122223333:policy/rotate-keys"]', '111122223333'),
  ('arn:aws:iam::111122223333:user/bob',   'bob',   '[]', '["arn:aws:iam::111122223333:policy/start-servers"]', '111122223333');

INSERT INTO iam_role (arn, name, assume_role_policy, inline_policies, attached_policy_arns, account_id, was_read) VALUES
  ('arn:aws:iam::111122223333:role/server-admin', 'server-admin',
   '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}',
   '[]', '["arn:aws:iam::aws:policy/AdministratorAccess"]', '111122223333', 1);

INSERT INTO iam_policy (arn, name, policy) VALUES
  ('arn:aws:iam::aws:policy/AdministratorAccess', 'AdministratorAccess',
   '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'),
  ('arn:aws:iam::111122223333:policy/rotate-keys', 'rotate-keys',
   '{"Version":"2012-10-17","Statement":[{"Sid":"RotateKeys","Effect":"Allow","Action":["iam:ListAccessKeys","iam:CreateAccessKey"],"Resource":"*"}]}'),
  ('arn:aws:iam::111122223333:policy/start-servers', 'start-servers',
   '{"Version":"2012-10-17","Statement":[{"Sid":"StartServers","Effect":"Allow","Action":["iam:PassRole","ec2:RunInstances"],"Resource":"*"}]}');

-- Each customer-managed policy has one version, the default.
INSERT INTO iam_policy_version (policy_arn, version_id, is_default, document)
  SELECT arn, 'v1', 1, policy FROM iam_policy WHERE arn NOT LIKE 'arn:aws:iam::aws:%';
