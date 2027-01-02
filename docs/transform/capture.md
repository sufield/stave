# Capturing snapshots for the iam-lean transform

The easiest way to capture is to run the bundled collector, which does everything
below automatically (read-only), then convert with the `transform` program from
[iam-lean](https://github.com/sufield/iam-lean):

```bash
# doctest:skip — needs AWS credentials and a capture
bash scripts/aws-snapshot.sh ./my-snapshot        # -> ./my-snapshot/raw/
git clone https://github.com/sufield/iam-lean && (cd iam-lean && lake build transform)
iam-lean/.lake/build/bin/transform ./my-snapshot/raw ./my-snapshot/observations \
  --account-id 123456789012 --now 2026-05-01T11:00:00Z
stave apply --observations ./my-snapshot/observations
```

The script prints the last two commands with your account ID and times filled
in. `transform` writes two snapshots an hour apart, starting at `--now`, so
`--now` is an hour before the capture.

This page is the reference for **manual or selective** capture: the exact AWS CLI
call per resource type, the **output filename**, and the **join key** the
extractor needs. All calls are read-only (SecurityAudit suffices).

Placeholders: `<bucket>` / `<role>` / `<user>` / `<group>` / `<keyid>` /
`<name>` = the resource name.

## Conventions

- **List calls** — use the exact file name shown. The transform recognizes
  these files by name (`iam_roles.json`, `s3_buckets.json`, …); a file with
  any other name is skipped.
- **Per-resource calls** — the response does not name its resource, so the
  file name carries it: `s3-public-access-<bucket>.json`,
  `role-attached-<role>.json`, `kms-key-<keyid>.json`. Name the file exactly
  as shown.
- **Self-describing responses** — `aws iam get-role`, `aws iam get-user`,
  `aws iam get-role-policy`, `aws iam get-user-policy`, `aws iam get-group-policy`
  and `aws opensearch describe-domain` name their resource inside the JSON. Any
  file name works.
- **A call that fails or is denied is "not collected"** — write no file (for
  S3, see below). An empty list says that there is nothing, and that can hide an
  exposure. If one inline policy of a role, user or group can't be read, leave
  out all of them. `aws-snapshot.sh` does this, and lists at the end which calls
  failed and why.
- Pass `--account-id <id>` and `--region <region>` to the transform. It
  builds the ARNs of roles, users, KMS keys and EBS volumes from them, since
  many responses carry no ARN. Get the account ID with
  `aws sts get-caller-identity --query Account --output text`.

## IAM

| Asset | Command | Output file | Key |
|---|---|---|---|
| roles (list) | `aws iam list-roles --output json` | `iam_roles.json` | name |
| role attached policies | `aws iam list-attached-role-policies --role-name <role> --output json` | `role-attached-<role>.json` | filename |
| role inline policies | `aws iam list-role-policies --role-name <role> --output json` | `role-inline-<role>.json` | filename |
| users (list) | `aws iam list-users --output json` | `iam_users.json` | name |
| user inline policies | `aws iam list-user-policies --user-name <user> --output json` | `user-inline-<user>.json` | filename |
| user attached policies | `aws iam list-attached-user-policies --user-name <user> --output json` | `user-attached-<user>.json` | filename |
| groups of a user | `aws iam list-groups-for-user --user-name <user> --output json` | `user-groups-<user>.json` | filename |
| groups (list) | `aws iam list-groups --output json` | `iam_groups.json` | name |
| group inline policies | `aws iam list-group-policies --group-name <group> --output json` | `group-inline-<group>.json` | filename |
| group attached policies | `aws iam list-attached-group-policies --group-name <group> --output json` | `group-attached-<group>.json` | filename |
| attached policy doc | `aws iam get-policy-version --policy-arn <arn> --version-id <default version> --output json` (`aws iam get-policy` gives the default version) | `policy-doc-<policy>.json` | filename |
| inline policy doc | `aws iam get-user-policy --user-name <user> --policy-name <pol> --output json` (or `aws iam get-group-policy` / `aws iam get-role-policy`) | any name | self-describing |
| password policy | `aws iam get-account-password-policy --output json` | `iam_password_policy.json` | name |
| root user: MFA and access keys | `aws iam get-account-summary --output json` | `iam_account_summary.json` | name |

**Who is an administrator** (`is_admin_equivalent`, `has_admin_access`) needs all
policies of a principal, and for a user also its groups and their policies.
`aws iam get-account-authorization-details` has all of it in one file, with any name,
and `aws-snapshot.sh` collects it. Without that file, `transform` needs the lists and
policy documents above. When one is missing and no other policy allows everything, it
leaves the fields out, and the controls are undecided.

`aws-snapshot.sh` also saves role tags (`iam-tags-<role>.json`), but the
provided transform does not read them yet.

## S3

| Asset | Command | Output file | Key |
|---|---|---|---|
| buckets (list) | `aws s3api list-buckets --output json` | `s3_buckets.json` | name |
| public access block | `aws s3api get-public-access-block --bucket <bucket>` | `s3-public-access-<bucket>.json` | filename |
| encryption | `aws s3api get-bucket-encryption --bucket <bucket>` | `s3-encryption-<bucket>.json` | filename |
| tags | `aws s3api get-bucket-tagging --bucket <bucket>` | `s3-tags-<bucket>.json` | filename |
| bucket policy | `aws s3api get-bucket-policy --bucket <bucket>` | `s3-policy-<bucket>.json` | filename |
| ACL | `aws s3api get-bucket-acl --bucket <bucket>` | `s3-acl-<bucket>.json` | filename |
| versioning | `aws s3api get-bucket-versioning --bucket <bucket>` | `s3-versioning-<bucket>.json` | filename |
| access logging | `aws s3api get-bucket-logging --bucket <bucket>` | `s3-logging-<bucket>.json` | filename |
| object ownership | `aws s3api get-bucket-ownership-controls --bucket <bucket>` | `s3-ownership-<bucket>.json` | filename |
| lifecycle | `aws s3api get-bucket-lifecycle-configuration --bucket <bucket>` | `s3-lifecycle-<bucket>.json` | filename |
| object lock | `aws s3api get-object-lock-configuration --bucket <bucket>` | `s3-object-lock-<bucket>.json` | filename |
| website | `aws s3api get-bucket-website --bucket <bucket>` | `s3-website-<bucket>.json` | filename |
| CORS | `aws s3api get-bucket-cors --bucket <bucket>` | `s3-cors-<bucket>.json` | filename |

S3 answers a setting that isn't configured with an error (`NoSuchBucketPolicy`,
`ServerSideEncryptionConfigurationNotFoundError`, …). Write `{}` for those
(the table's list shapes for public access block, encryption and tags). For
`AccessDenied`, write `{"Error":{"Code":"AccessDenied"}}`: the setting is
unknown, and the transform marks the bucket `safety_provable: false`. Never
write `{}` for a denied call; that records "not configured", which may hide
an exposure. `aws-snapshot.sh` does this.

## EC2

| Asset | Command | Output file | Key |
|---|---|---|---|
| EBS volumes | `aws ec2 describe-volumes --output json` | `ebs_volumes.json` | name |
| security groups | `aws ec2 describe-security-groups --output json` | `ec2_security_groups.json` | name |
| instances | `aws ec2 describe-instances --output json` | `ec2_instances.json` | name |

## Other services

| Asset | Command | Output file | Key |
|---|---|---|---|
| CloudTrail trails | `aws cloudtrail describe-trails --output json` | `cloudtrail_trails.json` | name |
| Config recorders | `aws configservice describe-configuration-recorders --output json` | `config_recorders.json` | name |
| OpenSearch domain | `aws opensearch describe-domain --domain-name <name> --output json` | `es_domain_<name>.json` | self-describing |
| CloudWatch alarms | `aws cloudwatch describe-alarms --output json` | `cloudwatch_alarms.json` | name |
| KMS keys (list) | `aws kms list-keys --output json` | `kms_keys.json` | name |
| KMS rotation | `aws kms get-key-rotation-status --key-id <keyid> --output json` | `kms-rotation-<keyid>.json` | filename |
| KMS key policy | `aws kms get-key-policy --key-id <keyid> --policy-name default --output json` | `kms-key-<keyid>.json` | filename |

## Additional calls collected by aws-snapshot.sh

`aws-snapshot.sh` also captures: `aws ec2 describe-network-interfaces`, `aws ec2 describe-instance-attribute
--attribute userData`, `aws cloudtrail get-event-selectors`, `aws ses
get-identity-dkim-attributes`, `aws ses list-identity-policies`.
