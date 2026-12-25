# Transform conformance pairs

Capture files and the obs.v0.1 snapshots a transform must write from them.
Use them to check a transform you write (or a coding agent writes) for
`stave apply`.

```bash
bash scripts/transform-conformance.sh -- <your transform command>
```

The script runs `<command> <case>/raw <out-dir> --account-id 000000000000
--now 2026-01-01T12:00:00Z` for each case and compares the files it writes
with `expected/`. Key order and asset order don't matter; every value does.

| Case | Asset types | What it covers |
|---|---|---|
| `iam` | user, group, role, password policy, policy | an `Action: *` inline user policy, a group with `iam:PassRole`, a role that trusts `*` with `AdministratorAccess` attached; the two AWS service-linked roles in the role list produce no asset |
| `s3` | bucket | a bucket with no public access block (its public-read policy is not captured); a private bucket with all four block settings, KMS encryption and a classification tag; a CloudTrail log bucket |
| `s3-access-denied` | bucket | the public-access-block read was denied, so the setting is unknown and the bucket is `safety_provable: false` |
| `ec2` | security group | a group open to `0.0.0.0/0` on port 22, and a VPC's default group |
| `ebs` | volume | an unencrypted volume |
| `kms` | key | a customer key with its policy and rotation status |
| `cloudtrail` | trail | a single-region trail with its event selectors |

## How they were made

`raw/` is `scripts/aws-snapshot.sh` output, captured from the AWS emulator
(account `000000000000`, so every ID and name is synthetic) and split by
service. Only `s3-access-denied/raw/s3-public-access-conf-private.json` was
written by hand. `expected/` is the output of iam-lean's `transform`
(github.com/sufield/iam-lean, commit `2c0adf3`):

```bash
transform <case>/raw <case>/expected --account-id 000000000000 --now 2026-01-01T12:00:00Z
```

The transform writes two snapshots an hour apart; both are expected.
`go test ./internal/contracts/validator/` checks every expected file
against Stave's observation schema.

The expected files record what the provided transform writes today,
including its gaps. A bucket policy is not captured by `aws-snapshot.sh`
(TASK-116), and group membership is not captured, so the `iam` case's
`conf-reader` shows nothing of the PassRole permission its group grants
(TASK-129). When the capture or the transform changes, regenerate the
pairs and review the diff.
