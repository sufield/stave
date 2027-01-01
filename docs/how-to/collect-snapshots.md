# Collect Snapshots

Stave reads JSON files and never calls AWS. This page is about the step before:
collecting the data for those files. For the tools that write them, see
[Import your snapshots](../getting-started/import-snapshots.md).

## Collect only what you need

**AWS Config is not required.** Use it only if you already pay for it.

**Go one service at a time.** Don't download the whole account. Ask Stave which
fields the controls of a service read, and collect those:

```bash
stave plan --services iam
```

**For IAM, prefer `GetAccountAuthorizationDetails`.** It returns the users, groups,
roles and policies together, with the trust policies, instead of several calls for
each role. It doesn't return access keys or MFA devices.

```bash
aws iam get-account-authorization-details --output json > 111111111111.json
```

Follow every page. The AWS CLI does so unless you pass `--no-paginate` or
`--max-items`. In your own code, repeat the call with `Marker` until `IsTruncated` is
`false`.

**Reuse what exists.** If another team already exports the same JSON, use its files.
Check when they were collected, and use that time as `captured_at`.

## Large accounts need memory

Stave keeps the whole report in memory. Most of it is undecided results: one for each
asset and each control whose data is missing. For a made-up account with S3 buckets
that have almost no data, two snapshots, on a laptop:

| Run | Memory | JSON report |
|---|---|---|
| 500 buckets, all controls | 1.3 GB | 35 MB |
| 2,000 buckets, all controls | 3 to 4.5 GB | 139 MB |
| 2,000 buckets, `--pack hipaa` | 1.7 GB | 60 MB |

`--format text` makes the output small, but needs the same memory. To need less:

- Evaluate one account at a time, each with its own snapshot folder.
- Run fewer controls: `--services`, `--pack` or `--exclude-controls`.
- Collect the fields that `stave plan` lists. Each field that is there removes its
  undecided results.

A narrower run says nothing about the controls it leaves out, and attack chains that
need them can't be found. `stave ci gate` says how many controls didn't run.

## Don't slow down the account

API limits are shared with the account's other tools, such as deployments. A collector
that uses them up makes those fail.

- Limit the number of parallel calls. Start with one or two for each service.
- When AWS answers `Throttling` or `TooManyRequestsException`, wait before the next
  try, longer each time. The AWS CLI and SDKs do this with
  `AWS_RETRY_MODE=standard`; `AWS_MAX_ATTEMPTS` sets the number of tries.
- Run outside busy hours.

## A failed call is "not collected"

If a call failed, was denied or was still throttled after the last try, leave its fields
out. **Never write `false` or an empty list.** Stave would read that as an answer, and
report a pass that nobody checked.

**A missing field means undecided, not safe.** Stave lists the check as indeterminate,
and exits with 5 if there are no violations.

An answer that a setting doesn't exist, such as `NoSuchBucketPolicy`, isn't a failed
call. It is a result.

## Add environment context

AWS doesn't know which of your accounts are production. Put it in a file,
`accounts.csv`:

```csv
account_id,environment
111111111111,production
222222222222,non-production
333333333333,production
```

Your collector joins this list with the trust policies of the roles, and writes
`identity.role.cross_env.reachable_from_lower_env` **on the production role**.
[`CTL.IAM.CROSS.ENV.PATH.001`](../controls/reference/iam.md) reads it.

| Write | When |
|---|---|
| `true` | The role trusts a listed non-production account, directly or through other roles, or it trusts everyone (`*`). No `Condition` limits that trust. |
| `false` | Every trust path was collected, every account in it is listed, and none leads to a non-production account. |
| nothing: leave the field out | An account isn't in the list, a path wasn't collected, or a trust has a `Condition` that the collector can't decide. |

One path that is `true` is enough, even if another one can't be decided.

`true` means that the role's trust allows it. The other account must also let someone
assume the role, and `accounts.csv` doesn't show that.

Don't guess the environment of an account. If you don't know it, leave the account out
of the list: the roles that trust it are then undecided, and the report names them.

### Try it

The folder [collect-snapshots](collect-snapshots/) has three made-up cases, and
[`add_environment.py`](collect-snapshots/add_environment.py), which does the join. In
each case, account 111111111111 has a role `deploy`. From the root of this repository:

```bash
make build
bash docs/how-to/collect-snapshots/run.sh
```

| Case | `deploy` trusts | Field | Result |
|---|---|---|---|
| `trusted-by-dev` | a role in 222222222222, non-production | `true` | violation, exit 3 |
| `trusted-by-prod` | a role in 333333333333, production, which trusts only an AWS service | `false` | no violation, exit 0 |
| `unlisted-account` | a role in 444444444444, which isn't in the list | left out | indeterminate, exit 5 |

The last one says what is missing:

```text
Indeterminate (1 control on 1 asset) — safety not proven
--------------------------------------------------
  critical   CTL.IAM.CROSS.ENV.PATH.001                   deploy
             Missing: identity.role.cross_env.reachable_from_lower_env
```

The script is an example. It decides no `Condition`: each one makes the role
undecided, unless another path is `true`. The same goes for `Deny` statements and
identity providers.

## One run for each environment

Keep the snapshots of each environment in their own folder, and run Stave once for each.
Each run can then leave out the controls that don't fit its environment:

```bash
# doctest:skip — needs your own snapshots
stave apply --observations snapshots/production --exclude-controls CTL.IAM.CROSS.ENV.001,CTL.IAM.TRUST.CROSSENV.ELEVATION.001
stave apply --observations snapshots/non-production --exclude-controls CTL.IAM.CROSS.ENV.PATH.001
```

`CTL.IAM.CROSS.ENV.PATH.001` is about production roles. The other two are about roles
that reach into production from outside it.

Make the join before you split the folders: a path can lead through several accounts.
An excluded control isn't checked, and an attack chain that requires it can't be
reported. So write down why you exclude it.
