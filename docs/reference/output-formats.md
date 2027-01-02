# Output Formats

Stave supports multiple output formats for different use cases.

## JSON

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json
```

Structured output following the `out.v0.1` schema. Machine-readable, suitable for piping to `jq` or ingestion by other tools. Results go to stdout; errors and logs go to stderr. Text is the default format; pass `--format json` explicitly.

`findings` holds confirmed violations only. Checks that could not decide are listed separately in `indeterminate`: a field missing from the observations (`missing_fields`), or a check that ran but could not decide, such as snapshots too far apart for the control's window (`gap_cause: "inconclusive"` with a `reason`). See [the output contract](../contract/output.md#indeterminate):

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq '.indeterminate // [] | length'
```

Assets in the latest snapshot that no control evaluated are listed in `unevaluated_assets` (each with `asset_id` and `asset_type`). An asset is unevaluated when no control applies to its type, or when every control that applies reads none of its fields, so it could only pass vacuously:

```bash
stave apply --controls testdata/e2e/e2e-s3-acl-recon/controls --observations testdata/e2e/e2e-s3-acl-recon/observations --format json | jq '.unevaluated_assets'
```

```bash
# Count violations
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq '(.findings | length) + (.chain_findings // [] | length)'

# List violated asset IDs
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq -r '.findings[].asset_id'

# Get unique violated control IDs
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq -r '.findings[].control_id' | sort -u
```

## Text

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format text
```

Human-readable output for terminal use. Text is the default format. Respects `NO_COLOR` environment variable and suppresses ANSI when stdout is not a TTY.

The default concise view shows a findings table with columns for severity, control ID, and asset. Each finding includes:

- **Control name** — the human-readable title from the control YAML
- **Trigger** — what specifically failed (the `defect` field from evaluation)
- **ACCEPTED** — only on findings covered by the `--acknowledgment-file`: who accepted it, if recorded, and when the acceptance expires

The **MITRE** column appears only when at least one finding has a MITRE ATT&CK mapping; otherwise it is omitted to save space.

After the findings table, the output shows:

- **Indeterminate** findings (controls that could not decide: data missing from the observation snapshot, or snapshots that do not cover the control's window) — text output lists each control **once**, with the assets it could not be evaluated on (`N assets: a, b, c`, truncated after 5 as `+N more`) and the missing fields merged across those assets; a check that ran but could not decide prints its reason on an `Undecided:` line. The heading counts unique controls and the assets they span, e.g. `Indeterminate (16 controls on 7 assets)`. Text output caps display at 3 controls by default and prints `... and N more controls (use --indeterminate-only to see all)`. Pass `--indeterminate-only` to see all indeterminate controls. JSON and SARIF outputs always include every indeterminate finding, one entry per control and asset.
- **Not evaluated** assets (`unevaluated_assets` in the JSON): one line per asset type, with the number of assets and the reason. The section appears with or without violations. `--verbose` adds the asset IDs. The reason is one of:
  - `no control applies to this type`: often another name for a type that Stave knows. If controls require the asset's kind under other types, the line names them (or their number, if more than three), e.g. `Controls for kind rds_cluster apply to aws_rds_instance.` Otherwise, if a known type of the same service differs by at most 3 characters, the line suggests it, e.g. `Did you mean aws_rds_instance?` A type of another service is suggested only when Stave doesn't know the service in the name, e.g. `aws_elb` for `aws_alb`.
  - `its controls read none of the fields it has`: the type is right, but the asset's property paths don't match what the controls read.

  `stave lint` warns about the first case before you evaluate (`UNKNOWN_ASSET_TYPE`). With `--strict` that warning exits 2.
- **Wrong kind** (`unlisted_kinds` in the JSON; when present): assets with a kind that Stave's list of asset types doesn't allow, e.g. `aws_iam_role has identity.kind "iam_role", expected role`. No control asks for such a kind, so Stave treats it as not collected, and the controls that depend on it are undecided. `stave lint` warns about it before you evaluate (`UNLISTED_ASSET_KIND`).
- **Can't be read** (`unread_policies` in the JSON; when present): IAM policies that are in the snapshot but can't be read, each with its principal and field, e.g. `identity.policies_json`. Role chains and permissions that depend on them are missing. The findings keep their other `contributing_fact_ids`. The exit code doesn't change. `stave-reason` refuses such a snapshot.
- **Compound Chains** and **Near-Miss Chains** (when present). Only the highest-severity near-miss chain is shown, marked `(undecided: data is missing)`, `(within its time limit: already unsafe)` or `(not evaluated)` when its missing control is not known to pass; when there are more, the output prints the count and the command to list them all: `stave apply <same flags> --format json | jq '.near_miss_chains'`
- **Last seen** (when the asset is missing from the newest snapshot): when it was last captured, on each finding and chain. SARIF has it as `stave/asset_last_seen_at` and `stave/unseen_assets`. See [what "not seen" means](../evaluation-semantics.md#assets-missing-from-the-newest-snapshot).
- **Chains not fully checked** (when present): chains that did not fire, but may be complete because data is missing. At least one control fails, the failing and undecided controls together reach the chain's `escalation_threshold`, and none of its `required_controls` holds. When `Missing:` names `account_id` or a field such as `network.vpc_id`, the chain links resources by it, and they don't have it. Only the most severe one is shown; list them all with `jq '.unchecked_chains'`. They don't change the exit code, and `--findings-only` hides them

Pass `--verbose` for the full view with evidence, reasoning, remediation actions, and exploitability tiers. For each compound chain it lists the failing controls and how many of them to fix to break the chain (`Fix any of` or `Fix at least N of`). A required control is enough on its own, so it is named first.

## SARIF

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format sarif
```

SARIF v2.1.0 output for integration with GitHub Code Scanning, VS Code SARIF Viewer, and other SARIF-compatible tools.

Indeterminate results are emitted as `kind: "review"`, `level: "warning"`, with the missing fields, if any, in `properties["stave/missing_fields"]`. Confirmed findings use the severity mapping below.

## Quiet Mode

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --quiet
```

Hides the result, in every format, also JSON. Errors and warnings still go to
stderr. Use the exit code to determine the result:
- `0` = no violations and no data gaps
- `3` = violations found
- `5` = no violations, but some controls are indeterminate (data missing or a check undecided) or some assets were not evaluated
- `2` / `4` = input or internal error

Treat anything other than `0` as not passing in a gate.

## Writing Output to a File

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json > evaluation.json
```

Redirect stdout to persist output. Errors and logs still go to stderr.

## Validation Output

The `lint` command defaults to text output but supports JSON:

```bash
stave lint --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json
```

```json
{
  "schema_version": "lint.v0.1",
  "valid": true,
  "summary": {
    "controls_checked": 1,
    "snapshots_checked": 3,
    "asset_observations_checked": 6,
    "identity_observations_checked": 0
  }
}
```

`valid` agrees with the exit code: with `--strict`, warnings make it `false`.

To lint a folder of controls without observations, pass `--in DIR --kind
control`. The text output ends with `Observations: not checked`.

`--format sarif` writes lint findings as a SARIF 2.1.0 log: one result per
finding, with the rule ID, level, message, fix, file and line. A clean
folder gives an empty `results` array.

```bash
stave lint --in testdata/e2e/e2e-01-violation/controls --kind control --format sarif
```

## Severity Mapping

| Stave severity | SARIF level | Code Scanning display |
|---|---|---|
| critical | error | Error (red) |
| high | error | Error (red) |
| medium | warning | Warning (yellow) |
| low | note | Note (blue) |
| info | note | Note (blue) |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success (no violations, or command completed) |
| 2 | Invalid input (bad flags, malformed files) |
| 3 | Violations found |
| 4 | Internal error |
| 5 | Inconclusive (no violations, but some checks are undecided or some assets were not evaluated) |
| 130 | Interrupted (SIGINT) |

`stave diff` on two folders uses the same codes:

| Code | Meaning |
|------|---------|
| 0 | Everything was seen and is fixed |
| 3 | Findings or chains remain, or new ones appeared |
| 5 | None remain or appeared, but some are in `not_seen` or `undecided` |

Exit 3 is a success — it means the tool found what it was looking for.

## Logging

Logs go to stderr and are separate from command output:

```bash
# Verbose logging
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations -v

# Debug logging
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations -vv

# doctest:skip — creates run.log in working tree
# JSON logs to file
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --log-format json --log-file run.log

# Include timestamps (breaks determinism)
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --log-timestamps
```
