-- One made-up account, loaded after schema.sql, with values as Steampipe
-- returns them. Anyone can read and list b-bad. b-good is a new bucket.
INSERT INTO _snapshot_meta VALUES ('2026-12-21T09:00:00Z', '111122223333', 'sample', 1);

INSERT INTO s3_bucket VALUES
  ('b-bad', 'arn:aws:s3:::b-bad', '111122223333', 'us-east-1', 0, 0, 0, 0,
   '{"Rules":[{"ObjectOwnership":"BucketOwnerPreferred"}]}',
   '{"Grants":[{"Grantee":{"Type":"CanonicalUser","ID":"0a","URI":null},"Permission":"FULL_CONTROL"},{"Grantee":{"Type":"Group","ID":null,"URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ"}],"Owner":{"ID":"0a"}}',
   '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::b-bad","arn:aws:s3:::b-bad/*"]}]}'),
  ('b-good', 'arn:aws:s3:::b-good', '111122223333', 'us-east-1', 1, 1, 1, 1,
   '{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}',
   '{"Grants":[{"Grantee":{"Type":"CanonicalUser","ID":"0a","URI":null},"Permission":"FULL_CONTROL"}],"Owner":{"ID":"0a"}}', NULL);
