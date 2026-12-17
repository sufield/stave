# Z3 Public-Exposure Example

A small Go program that uses Stave's library API to load an
observation snapshot and writes a tiny S3 public-exposure
property as SMT-LIB text for a solver to verify. Demonstrates the shape of the
pipeline:

```
observations dir
 -> Stave loader (library API)
 -> []asset.Snapshot
 -> per-bucket SMT-LIB query
 -> z3 -in: sat/unsat verdict
```

Neither this program nor the `stave` binary starts a solver or
links Z3: the program prints text and you pipe it into `z3`.

## Prerequisites

This example writes SMT-LIB text and starts no
solver, so it needs no cgo and no Z3 headers. Install the `z3`
command (tested with Z3 5.5.0):

| OS | Command |
|---|---|
| macOS (Homebrew) | `brew install z3` |
| Linux | the `z3` binary from the [Z3 5.5.0 release](https://github.com/Z3Prover/z3/releases/tag/z3-5.5.0), or the devcontainer image |

Then pipe the program's output into it, from the `stave/` directory:

```bash
go run ./examples/z3-public-exposure build/docker/demo/scenarios/01/bad | z3 -in
```

See [`../PREREQUISITES.md`](../PREREQUISITES.md) for the
prerequisites of the SMT CLI / Soufflé / Prolog / Python-venv
examples.

## Architectural note

Stave's evaluator is the in-process Google CEL backend. This
example does not replace, swap with, or shadow that evaluator;
it shows how a separate Go program can compose Stave's library
API with an SMT solver to answer a different shape of question
(SAT/UNSAT over a logical model) than CEL is built for.

If you want Z3 reasoning across more service domains, fork this
example or copy its pattern. Anything you build stays
independent of the Stave release pipeline.

## Run it via the demo Docker image

The simplest way is via the existing demo image, which ships
this example and the `z3` 5.5.0 command:

```bash
cd <repo-root>/stave
docker compose build
docker compose run --rm -T stave --z3-example
```

The container runs `z3-example /work/observations | z3 -in`
against scenario 01's observations and prints the verdict.

## Run on the host

The program is part of Stave's Go module and uses only Stave's
public library API (`pkg/stave`). From the `stave/` directory,
point it at any obs.v0.1 directory and pipe the output into
`z3`:

```bash
go run ./examples/z3-public-exposure <observations-dir> | z3 -in
```

It reads the latest snapshot in the directory. Each bucket is one
query; the solver prints the query's label, which says what sat
and unsat mean, then its answer. Scenario 01 of the demo image,
`bad` then `fixed`:

```
company-docs (public_read=true): sat = UNSAFE or unknown, public read is possible because the snapshot lacks storage.controls.public_access_fully_blocked, unsat = SAFE, public read is provably impossible under this model
sat
company-docs (public_read=false): sat = UNSAFE or unknown, public read is possible because the snapshot lacks storage.controls.public_access_fully_blocked, unsat = SAFE, public read is provably impossible under this model
unsat
```

## Inputs the example reads

For each `aws_s3_bucket` asset in the latest snapshot, the example
reads two boolean properties, named as the catalog's S3 controls
name them:

| Property path | Meaning |
|---------------|---------|
| `storage.access.public_read` | The bucket grants public read |
| `storage.controls.public_access_fully_blocked` | Block Public Access blocks all public access to the bucket |

The query asks for `public_read ∧ ¬fully_blocked`. A property the
snapshot doesn't have gets no assertion, so the solver may choose
either value: missing data can make the answer sat ("UNSAFE or
unknown", and the label names the missing property), but never
provably safe.

A production-shaped solver would parse the full bucket-policy
JSON and encode condition operators rather than relying on the
collector's booleans. The example uses the booleans to keep the
query legible.

## What the example does NOT cover

- **Cross-resource composition** — the model here is one
 bucket at a time. Real solver work would compose bucket
 policy + IAM policy + PAB + ACL into one constraint system.
- **Suggested-fix extraction** — a solver can return the
 satisfying assignment that proves the bucket unsafe; the
 example only asks for sat/unsat.
- **Other service domains** — IAM authorization beyond S3
 reach, KMS key policies, VPC endpoint policies. Each would
 be its own model.

The point of this example is to show how to compose the Stave
library and an SMT solver through a pipe. Extending
it is a project decision.

## Using another solver

The output is plain SMT-LIB 2, so any solver that reads it from
stdin works the same way, for example `cvc5 --lang smt2`.
