# Output Formats

Stave supports multiple output formats for different use cases.

## JSON

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json
```

Structured output following the `out.v0.1` schema. Machine-readable, suitable for piping to `jq` or ingestion by other tools. Results go to stdout; errors and logs go to stderr. Text is the default format; pass `--format json` explicitly.

`findings` holds confirmed violations only. Controls that could not be evaluated because a field was missing from the observations are listed separately in `indeterminate`, each with its `missing_fields`:

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq '.indeterminate // [] | length'
```

Assets in the latest snapshot that no control evaluated are listed in `unevaluated_assets` (each with `asset_id` and `asset_type`) and counted in `summary.unevaluated`. An asset is unevaluated when no control applies to its type, or when every control that applies reads none of its fields, so it could only pass vacuously:

```bash
stave apply --controls testdata/e2e/e2e-s3-acl-recon/controls --observations testdata/e2e/e2e-s3-acl-recon/observations --format json | jq '.unevaluated_assets'
```

```bash
# Count violations
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq '.summary.violations'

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

The **MITRE** column appears only when at least one finding has a MITRE ATT&CK mapping; otherwise it is omitted to save space.

After the findings table, the output shows:

- **Indeterminate** findings (controls that could not be evaluated due to data missing from the observation snapshot) — text output lists each control **once**, with the assets it could not be evaluated on (`N assets: a, b, c`, truncated after 5 as `+N more`) and the missing fields merged across those assets. The heading counts unique controls and the assets they span, e.g. `Indeterminate (16 controls on 7 assets)`. Text output caps display at 3 controls by default and prints `... and N more controls (use --indeterminate-only to see all)`. Pass `--indeterminate-only` to see all indeterminate controls. JSON and SARIF outputs always include every indeterminate finding, one entry per control and asset.
- **Compound Chains** and **Near-Miss Chains** (when present). Only the highest-severity near-miss chain is shown; when there are more, the output prints the count and the command to list them all: `stave apply <same flags> --format json | jq '.near_miss_chains'`

Pass `--verbose` for the full view with evidence, reasoning, remediation actions, and exploitability tiers.

## SARIF

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format sarif
```

SARIF v2.1.0 output for integration with GitHub Code Scanning, VS Code SARIF Viewer, and other SARIF-compatible tools. Supports `--baseline` for baseline state comparison.

Indeterminate results are emitted as `kind: "review"`, `level: "warning"`, with the missing fields in `properties["stave/missing_fields"]`. Confirmed findings use the severity mapping below.

## Quiet Mode

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --quiet
```

Suppresses all output. Use the exit code to determine the result:
- `0` = no violations and no data gaps
- `3` = violations found
- `5` = no violations, but some controls are indeterminate (data missing) or some assets were not evaluated
- `2` / `4` = input or internal error

Treat anything other than `0` as not passing in a gate.

## Writing Output to a File

```bash
stave apply --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations > evaluation.json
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

## Coverage Graph Output

The `graph coverage` command outputs in DOT (default) or JSON format:

```bash
# DOT graph (pipe to graphviz)
stave-author graph coverage --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations | dot -Tpng > coverage.png

# JSON output
stave-author graph coverage --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations --format json | jq .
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
| 1 | Security-audit gating (findings exceed `--fail-on` threshold) |
| 2 | Invalid input (bad flags, malformed files) |
| 3 | Violations found |
| 4 | Internal error |
| 5 | Indeterminate (no violations, but data gaps exist or some assets were not evaluated) |
| 6 | Attestation failed (tampered or unsigned when required) |
| 130 | Interrupted (SIGINT) |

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
