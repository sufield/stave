# Write a Control

Write your own control, check it, and run it on a snapshot. Each step
below runs as written from the root of a stave checkout.

## 1. Copy a similar control

Start from a built-in control that reads the same asset type. The
built-in catalog is under [`internal/controls/`](../../internal/controls/),
one folder per service:

```bash
mkdir -p my-controls
cp internal/controls/s3/encrypt/CTL.S3.ENCRYPT.001.yaml my-controls/public-read.yaml
```

Give the control an ID with your own prefix, such as
`CTL.ACME.S3.PUBLICREAD.001`. Don't reuse a built-in ID: `stave lint`
reports it as `CONTROL_SHADOWS_BUILTIN`, and the built-in compound
chains would treat your control as the built-in one.

Replace the file with your rule:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/sufield/stave/v0.0.4/internal/schemas/control/v1/control.schema.json
dsl_version: ctrl.v1
id: CTL.ACME.S3.PUBLICREAD.001
name: S3 bucket must not be publicly readable
description: Anyone on the internet can read objects in a publicly readable bucket.
domain: exposure
severity: high
scope_tags: [aws, s3]
type: unsafe_state
classification: state_assertion
applicable_asset_types: [aws_s3_bucket]
params:
  attack_stage: exfiltration
unsafe_predicate:
  all:
    - field: properties.storage.kind
      op: eq
      value: bucket
    - field: properties.storage.access.public_read
      op: eq
      value: true
tests:
  - name: public bucket fires
    verdict: VIOLATION
    asset:
      asset_id: "res:aws:s3:bucket:open"
      asset_type: aws_s3_bucket
      vendor: aws
      properties:
        storage: {kind: bucket, access: {public_read: true}}
  - name: private bucket passes
    verdict: PASS
    asset:
      asset_id: "res:aws:s3:bucket:closed"
      asset_type: aws_s3_bucket
      vendor: aws
      properties:
        storage: {kind: bucket, access: {public_read: false}}
```

The fields a control can read for each asset type are declared in the
asset schemas under
[`internal/schemas/observation/v1/asset-types/`](../../internal/schemas/observation/v1/asset-types/)
(for example `aws_s3_bucket.schema.json`). `stave lint` reports a field
that isn't declared there as `CONTROL_UNDECLARED_FIELD`.

**Editor support.** The first line points editors that use
yaml-language-server (such as the VS Code YAML extension) at the control
schema, pinned to release v0.0.4. The schema uses JSON Schema draft
2020-12. It was checked with `check-jsonschema`, a command-line
validator; editor support for draft 2020-12 was not tested and may be
partial. The v0.0.4 schema accepts `dsl_version: ctrl.v1` only; use the
tag of the release you run.

## 2. Write tests

The `tests:` list holds sample assets with the verdict each must get:
`VIOLATION` when the control should fire, `PASS` when it should not.
Write at least one of each. `stave lint` evaluates them and reports a
wrong verdict as `CONTROL_TEST_VERDICT_MISMATCH`.

## 3. Lint

```bash
# doctest:skip — needs my-controls from step 1
stave lint --in my-controls --kind control --strict
```

This checks every control file in the folder without observations: the
schema, the tests, and predicate defects such as a rule that can never
fire. The output ends with the number of controls checked and
`Observations: not checked`. `--strict` turns warnings into a failing
exit code. `--format sarif` writes the findings for code scanning.

To lint on every commit, add the `stave-lint-controls` hook to
`.pre-commit-config.yaml`. It runs the `stave` on your `PATH`, and is in
the releases after v0.0.4; set `rev` to one of them:

```yaml
repos:
  - repo: https://github.com/sufield/stave
    rev: <release tag>
    hooks:
      - id: stave-lint-controls
        args: [--in, my-controls, --kind, control, --strict]
```

## 4. Apply it to a sample snapshot

```bash
# doctest:skip — needs my-controls from step 1
stave apply --controls my-controls --observations examples/public-bucket/observations --max-unsafe 1h
```

The sample bucket is publicly readable, so the control fires and the
command exits 3 (violations found).

A folder given alone replaces the built-in catalog: only the controls in
it are evaluated. To run your controls and the built-in catalog in one
run, add `builtin` as a source:

```bash
# doctest:skip — needs my-controls from step 1
stave apply --controls builtin --controls my-controls --observations examples/public-bucket/observations --max-unsafe 1h
```

`--controls builtin,my-controls` is the same. A control in your folder
that reuses a built-in ID (or two folders that share an ID) stops the run
with exit 2, so one control never silently replaces another. To silence a
built-in control, pass `--exclude-controls CTL.S3.PUBLIC.001`; an ID that
is not in the loaded set is also exit 2. `./builtin` is a folder named
builtin, not the catalog.

`stave apply` also checks each control for the defects that could make
it report an unsafe asset as safe (`CONTROL_CONTRADICTION`,
`CONTROL_TAUTOLOGY`, `CONTROL_TYPE_MISMATCH`, `CONTROL_VALUE_AND_PARAM`).
For a `ctrl.v1` control it prints a warning to stderr and evaluates the
control as before; a control that declares `ctrl.v1.1.0` or later is
refused with exit 2.

## Run it from Go

A Go program names the same sources in `ControlSources`. It can also add
your own chains: a chain reports controls that fail together on one asset as
one compound finding. Save this chain, which joins your control with a
built-in one, as `my-chains/public.yaml`:

```yaml
id: acme_public_unblocked
name: Public bucket without a safety net
description: Anyone can read the bucket, and Block Public Access is off.
controls:
  - CTL.ACME.S3.PUBLICREAD.001
  - CTL.S3.CONTROLS.001
escalation_threshold: 2
compound_severity: critical
```

Save this as `my-check/main.go` and run `go run ./my-check`:

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/sufield/stave/pkg/stave"
)

func main() {
	report, err := stave.Apply(context.Background(), stave.Config{
		SnapshotsDir:   "examples/public-bucket/observations",
		ControlSources: []string{stave.Builtin, "my-controls"},
		ChainSources:   []string{stave.Builtin, "my-chains"},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(report.Status)
	for _, f := range report.Findings {
		fmt.Println(f.Severity, f.ControlID)
	}
	for _, c := range report.ChainFindings {
		fmt.Println(c.Severity, c.ChainID)
	}
}
```

It prints your control's finding beside the built-in ones, then your chain:

```text
NON_COMPLIANT
high CTL.ACME.S3.PUBLICREAD.001
high CTL.S3.CONTROLS.001
critical CTL.S3.PUBLIC.001
critical acme_public_unblocked
```

`stave.Builtin` is the built-in catalog; leave it out to run only your own
controls or chains. An ID that is in two sources is an error, and so is a
folder that is missing or empty. `GateConfig`, `ReadinessOptions` and
`ValidateConfig` have `ControlSources` too. The command line runs only the
built-in chains. In your own module, run `go get github.com/sufield/stave`
first; both fields are in the releases after v0.0.4.

## Contributing to the built-in catalog

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the PR checklist,
including golden file regeneration and consistency checks.
