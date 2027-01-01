# Cross-Environment Extractor

Detects transitive trust paths from non-production to production
environments via `sts:AssumeRole` chains.

## Implementation

**Source:** `iam-lean/Stave/Extract/CrossEnv.lean`
(`Extract.CrossEnv` namespace)

Pure function over already-collected IAM role JSON. No live API calls.

### Pipeline

1. **`trusted`** reads a role's `AssumeRolePolicyDocument`: who may assume the role,
   and whether something in it can't be decided.
2. **`search`** follows the trust of one production role backwards, nearest roles
   first, until it finds a lower environment or has seen every path.
3. **`analyzeCrossEnv`** does this for each role in a production account.

### Rules

| `reachable_from_lower_env` | When |
|---|---|
| `true` | The role trusts a listed staging or development account, directly or through other roles, or it trusts everyone (`*`), and no `Condition` limits that trust. |
| `false` | Every trust path was collected, every account in it is listed, and none leads to a lower environment. |
| no field | An account isn't listed, a role on the path or a page of the role list is missing, or a trust has something that isn't decided here: a `Condition`, a `Deny`, `NotAction`, `NotPrincipal` or an identity provider. |

One path that is `true` is enough, even if another one can't be decided. Without the
field, Stave reports the check as indeterminate, not as passed.
[Collect snapshots](how-to/collect-snapshots.md) explains the rules.

### Input

The `roles` parameter expects the raw `aws iam list-roles` JSON —
each element has `Arn` and `AssumeRolePolicyDocument` fields.

The `envMap` maps 12-digit account IDs to environment classifications.
Source this from AWS Organizations tags, SSM parameters, or a
configuration file.

## Output (obs.v0.1)

A role with `false` has only that field. If the role trusts `*`, `source_env` is
`unknown`.

```json
{
  "id": "arn:aws:iam::111111111111:role/devops-deploy",
  "type": "aws_iam_role",
  "vendor": "aws",
  "properties": {
    "identity": {
      "kind": "role",
      "role": {
        "cross_env": {
          "reachable_from_lower_env": true,
          "source_env": "development",
          "path_hop_count": 2,
          "via_bridge_role": "arn:aws:iam::999999999999:role/shared-deploy"
        }
      }
    }
  }
}
```

## Verified properties

`CrossEnv.lean` has a `#guard` for each rule above, which the build checks: direct
trust, trust through a role or a whole account, `*`, each kind of trust that can't be
decided, and an undecided path beside one that is `true`.

## Control that evaluates this output

| Control | What it checks | Severity |
|---|---|---|
| CTL.IAM.CROSS.ENV.PATH.001 | A lower environment can reach the production role, directly or through other roles (`reachable_from_lower_env`) | critical |

`CTL.IAM.CROSS.ENV.001` doesn't read this output. Its field, `cross_env_prod_access`,
belongs on the role that reaches into production, and this extractor describes the
role in production.

## Working example

`iam-lean/examples/extractors/cross-env/` has a `vulnerable/` and a `safe/` input
folder. `transform` runs this extractor when the folder contains `iam_roles.json` and `account-environments.json`.
From the iam-lean folder:

```bash
examples/extractors/run.sh cross-env
```

Or by hand:

```bash
# doctest:skip — runs in the iam-lean repo on transform output; examples/extractors/run.sh checks it
lake build transform
.lake/build/bin/transform examples/extractors/cross-env/vulnerable /tmp/obs --account-id 111111111111
stave apply --observations /tmp/obs --include-atomic --eval-time 2026-01-02T00:00:00Z
```

The controls that fire are listed in `examples/extractors/cross-env/expected-controls.txt`.
