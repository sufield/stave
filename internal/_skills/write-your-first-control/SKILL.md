---
name: stave-write-your-first-control
description: Author, test, and verify a custom Stave control with stave lint and stave apply
triggers:
  - write a control
  - author a control
  - custom detection
  - add a security policy to Stave
  - new control YAML
requires:
  - a built stave binary (run stave-setup first)
---

# stave-write-your-first-control

## What this skill does
Walks you through authoring a new control, then proves it fires on the
positive case and stays quiet on the negative case.

**Time:** ~20 minutes. **No AWS needed.**

Controls are YAML match rules (`unsafe_predicate:` with `all:`/`any:` groups of
`field`/`op`/`value`). CEL is the internal evaluation engine — you never write it.
`stave lint` checks the YAML and its tests; `stave apply` runs it on a snapshot.

## Steps

### 1. State the property to detect
e.g. "An S3 bucket must have access logging enabled."

### 2. Find the field
The fields a control can read are declared per asset type in
`internal/schemas/observation/v1/asset-types/<asset_type>.schema.json`.
To see what a real snapshot carries:
```
jq '.assets[] | select(.type == "aws_s3_bucket") | .properties' \
  examples/public-bucket/observations/2026-01-02T000000Z.json
```

### 3. Copy a similar control
```
mkdir -p my-controls
cp internal/controls/s3/encrypt/CTL.S3.ENCRYPT.001.yaml my-controls/my-control.yaml
```
Change `id` to your own prefix (e.g. `CTL.ACME.S3.LOG.001`); reusing a built-in
ID is reported as `CONTROL_SHADOWS_BUILTIN`. Edit `name`, `description`,
`applicable_asset_types` and `unsafe_predicate`.

### 4. Write tests
Add a `tests:` list with at least one `verdict: VIOLATION` asset (unsafe) and one
`verdict: PASS` asset (safe). See `docs/how-to/write-a-control.md` for the shape.

### 5. Lint
```
stave lint --in my-controls --kind control --strict
```
Must exit 0. It checks the schema, evaluates the tests
(`CONTROL_TEST_VERDICT_MISMATCH`), and finds predicates that can never or always
fire (`CONTROL_CONTRADICTION`, `CONTROL_TAUTOLOGY`) and fields no asset schema
declares (`CONTROL_UNDECLARED_FIELD`).

### 6. End-to-end proof
```
stave apply --controls my-controls --observations <obs-dir>/ --max-unsafe 1h
```
A folder alone replaces the built-in catalog, so only your controls run. Exit 3
means a control fired. `--controls builtin,my-controls` runs both; a reused ID
is exit 2.

## Success
You authored a control, gave it pass/fail tests, linted it, and watched it fire on
the positive case only. You can now encode org-specific policy in Stave.

## Advanced: adding to the built-in catalog
Drop the YAML under `internal/controls/<service>/<aspect>/` and follow
`docs/CONTRIBUTING.md` (ID format, golden files, the catalog gate in
`architecture/testdata/control_violations.txt`).
