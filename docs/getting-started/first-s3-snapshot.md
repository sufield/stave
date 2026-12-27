# First S3 snapshot

Check one S3 bucket in your AWS account. It takes a few minutes. Your data
stays on your computer: the script only reads, and Stave makes no network calls.

## 1. What you need

- [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), logged in to the account that owns the bucket
- `jq`
- `stave`, built in this folder with `make build`
- Read access to the bucket

These ten permissions are enough. `SecurityAudit`, the AWS managed policy, also works.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetBucketTagging"
      ],
      "Resource": "arn:aws:s3:::my-bucket"
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetAccountPublicAccessBlock",
      "Resource": "*"
    }
  ]
}
```

## 2. Take the snapshot

```bash
bash scripts/snapshot-s3-bucket.sh my-bucket
```

It writes `my-snapshot/my-bucket.json`, from these read-only calls:

| Call | What it is for |
|------|----------------|
| `sts get-caller-identity` | your account ID; needs no permission |
| `s3api get-bucket-policy`, `get-bucket-policy-status`, `get-bucket-acl` | public read and list |
| `s3api get-public-access-block`, `s3control get-public-access-block` | Public Access Block of the bucket and of the account |
| `s3api get-bucket-encryption` | encryption |
| `s3api get-bucket-ownership-controls` | object ownership |
| `s3api get-bucket-versioning` | versioning |
| `s3api get-bucket-logging` | access logging |
| `s3api get-bucket-tagging` | tags |

If a call fails, the script says so and leaves the field out:

```
Not read: bucket policy (AccessDenied)
Left out, so Stave can't decide on them: storage.access.public_read, storage.access.public_list
```

## 3. Evaluate it

```bash
# doctest:skip — needs your own snapshot
./stave apply --observations my-snapshot --findings-only
```

## 4. Read the result

| Result | What it means | What to do |
|--------|---------------|------------|
| **Finding** | The snapshot shows a problem. `CTL.S3.PUBLIC.001` means the bucket is open to anyone on the internet, to read or to list. A policy that allows only listing shows up as `CTL.S3.PUBLIC.LIST.001` | `./stave diagnose control CTL.S3.PUBLIC.001` explains the control |
| **Undecided** | A field is missing, so Stave can't say safe or unsafe. **It is not a pass** | If the script said it couldn't read the field, allow that call and take the snapshot again |
| Neither | The control passed, or doesn't apply to this bucket | Nothing |

`--findings-only` hides the undecided controls. To see them, with the missing
fields:

```bash
# doctest:skip — needs your own snapshot
./stave apply --observations my-snapshot --indeterminate-only
```

The list is long, because this script reads only the basics and Stave has many
more S3 controls. To check one control, search the list for its ID. No finding
and not on the list means that it passed, or doesn't apply to this bucket.

Two controls read a missing field as "not set": `CTL.S3.GOVERNANCE.001` (tags)
and `CTL.S3.OWNERSHIP.001` (object ownership). If the script couldn't read
those, it tells you to ignore the finding.

The exit code is 3 with findings and 5 with only undecided controls.

**Next:** for the whole account, see
[Your own AWS account](../../README.md#your-own-aws-account).
