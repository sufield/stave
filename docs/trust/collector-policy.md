# Collector IAM Policy

Stave's collector requires a read-only IAM role. Every granted
action is Get, List, or Describe — no write, no modify, no delete.

## Audit the policy before granting access

### Human audit

[View the full policy document](collector-policy/collector-policy.json)

52 actions across 10 AWS services. Every action is listed. Read it.

| Service | Actions | What It Reads |
|---|---|---|
| CloudTrail | DescribeTrails, GetEventSelectors | Trail configs, data event settings |
| CloudWatch | DescribeAlarms | Alarm definitions |
| Config | DescribeConfigurationRecorders | Recorder settings |
| EC2 | DescribeInstances, DescribeVolumes, DescribeSecurityGroups, DescribeNetworkInterfaces, DescribeInstanceAttribute | Compute, storage, network configs, and the user data of instances |
| IAM | GetAccountAuthorizationDetails, GetAccountPasswordPolicy, GetAccountSummary, GetGroupPolicy, GetPolicy, GetPolicyVersion, GetRole, GetRolePolicy, GetUser, GetUserPolicy, ListAttachedGroupPolicies, ListAttachedRolePolicies, ListAttachedUserPolicies, ListGroupPolicies, ListGroups, ListGroupsForUser, ListRolePolicies, ListRoleTags, ListRoles, ListUserPolicies, ListUsers | Policies, roles, users, groups |
| KMS | GetKeyPolicy, GetKeyRotationStatus, ListKeys | Key configs, rotation status |
| OpenSearch | DescribeDomain, ListDomainNames | Domain configs |
| S3 | GetBucketAcl, GetBucketCORS, GetBucketLogging, GetBucketObjectLockConfiguration, GetBucketOwnershipControls, GetBucketPolicy, GetBucketPublicAccessBlock, GetBucketTagging, GetBucketVersioning, GetBucketWebsite, GetEncryptionConfiguration, GetLifecycleConfiguration, ListAllMyBuckets | Bucket configs, access settings |
| SES | GetIdentityDkimAttributes, ListIdentities, ListIdentityPolicies | Email identity configs |
| STS | GetCallerIdentity | Caller identity (own account ID) |

### Machine audit

[View the SMT proof](collector-policy/verify-readonly.smt2)

The proof verifies that every action in the policy has a read-only
verb prefix (Get, List, or Describe). Run it with Z3:

```bash
z3 docs/trust/collector-policy/verify-readonly.smt2
# Expected output: unsat (no non-read-only action found)
```

`unsat` means Z3 could not find any action that violates the
read-only property. With a write action in the file, Z3 would return
`sat`. A test checks that the file has the same actions as the policy.

### Deploy the role

[CloudFormation template](collector-policy/collector-role.yaml)

```bash
aws cloudformation deploy \
  --template-file docs/trust/collector-policy/collector-role.yaml \
  --stack-name stave-collector \
  --parameter-overrides ExternalId=your-chosen-id \
  --capabilities CAPABILITY_NAMED_IAM
```

## What the collector does NOT do

- No write operations (no PutObject, no CreateBucket, no ModifyInstance)
- No credential creation (no CreateAccessKey, no CreateToken)
- No cross-account access (no AssumeRole to other accounts)
- No network operations (no CreateSecurityGroup, no AuthorizeIngress)
- No object access (no GetObject, no SelectObjectContent — reads bucket
  configs, never object contents)
- No delete operations of any kind

It does read the user data of EC2 instances, to look for secrets in it
(`DescribeInstanceAttribute`). If a startup script contains a password, the
snapshot contains it too, so store snapshots as you store secrets.

## Updating the policy

When the collector gains support for a new AWS service, the action
list grows. The update process:

1. Add the new actions to `collector-policy.json`, `collector-role.yaml`,
   `verify-readonly.smt2` and the table above
2. Run `go test ./scripts`: it fails if the four differ, or if the policy
   doesn't allow a call of `scripts/aws-snapshot.sh` or of the
   [manual capture guide](../transform/capture.md)
3. Run `z3 verify-readonly.smt2` — must return `unsat`
4. Users redeploy the CloudFormation stack
