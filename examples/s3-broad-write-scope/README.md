# Example — S3 Broad Write Scope

Demonstrates the `s3-broad-write-scope` pattern using both
**CEL** (state assertion via `pkg/stave`) and **Z3** (witness
extraction via SMT-LIB piped into `z3`), grounded in
**4** of the 35 H1/disclosure fixtures in
the HackerOne stages reference: Shopify reports 93691
and 98819, BCM 764243, and Shopify 94502.

The bug: a signed S3 upload policy uses a **prefix** rule
(`starts-with $key files/`) instead of binding each upload to a
single exact key. Anyone with a signed POST URL can write to
*any* object key under the prefix — including paths the
application never expected.

This is the first iteration where Z3 actually does something
CEL alone cannot. CEL detects the unsafe state ("the policy is
in prefix mode"). Z3 enumerates a concrete key the policy
admits but the application's intended-key pattern excludes —
the *witness* that turns "your policy is too permissive" into
"here is the specific filename a tester can write."

## Prerequisites

This example's `smtprove/` program writes SMT-LIB text and starts no
solver, so it needs no cgo and no Z3 headers. Install the `z3`
command (tested with Z3 5.5.0):

| OS | Command |
|---|---|
| macOS (Homebrew) | `brew install z3` |
| Linux | the `z3` binary from the [Z3 5.5.0 release](https://github.com/Z3Prover/z3/releases/tag/z3-5.5.0), or the devcontainer image |

Then pipe the program's output into it, from the `stave/` directory:

```bash
go run ./examples/s3-broad-write-scope/smtprove | z3 -in
```

See [`../PREREQUISITES.md`](../PREREQUISITES.md) for the
prerequisites of the SMT CLI / Soufflé / Prolog / Python-venv
examples.

## Two binaries, two questions

```
examples/s3-broad-write-scope/
├── README.md
├── main.go # CEL: does the unsafe predicate hold?
├── controls/
│ └── CTL.S3.WRITE.SCOPE.001.yaml
├── fixtures/
│ ├── before/observations/{T1,T2}.json # allowed_key_mode=prefix
│ └── after/observations/{T1,T2}.json # allowed_key_mode=exact
├── smtprove/
│ └── main.go # Z3: is there an admitted key outside the intended set?
└── expected/
 ├── before-output.txt
 ├── after-output.txt
 ├── z3-before-output.txt
 └── z3-after-output.txt
```

`smtprove/` writes SMT-LIB text and starts no solver, so it is part
of Stave's Go module and builds with `CGO_ENABLED=0`; the solver runs
only on the other end of the pipe. The program reads observation JSON
directly, illustrating that the obs.v0.1 schema is consumable
by any reasoner.

## CEL side — `main.go`

From the repo's `stave/` directory:

```bash
go run ./examples/s3-broad-write-scope # both phases
go run ./examples/s3-broad-write-scope before # vulnerable only
go run ./examples/s3-broad-write-scope after # remediated only
```

Captured output:

```
=== before (prefix-mode) ===
 status: NON_COMPLIANT total_assets=1 violations=1 unevaluated=1
 CTL.S3.WRITE.SCOPE.001 fired on 1 asset(s):
 - acme-uploads-signed-policy severity=high exposure_score=100.00
 assertion: fires=true (expected) ✓

=== after (exact-mode) ===
 status: COMPLIANT total_assets=1 violations=0 unevaluated=1
 CTL.S3.WRITE.SCOPE.001: no findings
 assertion: fires=false (expected) ✓
```

The fixture carries two assets: the bucket and the upload policy
(`s3_upload_policy` is modelled as a separate asset because the
vulnerability lives in the policy contract, not in the bucket).
This run loads only `CTL.S3.WRITE.SCOPE.001`, which checks the
upload policy, so `total_assets=1` counts the policy and
`unevaluated=1` is the bucket: no control in this run checked it,
so the result says nothing about the bucket.

## Z3 side — `smtprove/`

Needs the `z3` command (see Prerequisites).

```bash
cd stave
go run ./examples/s3-broad-write-scope/smtprove before | z3 -in
go run ./examples/s3-broad-write-scope/smtprove after | z3 -in
```

Captured output for `before`:

```
=== before (prefix-mode) ===
  policy mode: prefix   exemplar: files/*
  admitted set: [files/abc-uuid/photo.png files/admin.html files/../etc/passwd]
  intended set: ["files/abc-uuid/photo.png"]
  verdict: sat = an admitted key falls outside the intended set, unsat = every admitted key is intended
sat
```

For `after`:

```
=== after  (exact-mode) ===
  policy mode: exact   exemplar: files/abc-uuid/photo.png
  admitted set: [files/abc-uuid/photo.png]
  intended set: ["files/abc-uuid/photo.png"]
  verdict: sat = an admitted key falls outside the intended set, unsat = every admitted key is intended
unsat
```

Z3 answers `sat` on the prefix-mode policy, and the per-key
queries name a witness key
the policy admits but the application never wanted —
`files/admin.html`. On the exact-mode policy it returns
`UNSAT`: every admitted key is in the intended set.

## Modelling note — what Z3 is actually doing

The program models the search space as a finite
enum of named witness keys encoded as integer constants:

```
0 = "files/abc-uuid/photo.png" (intended)
1 = "files/admin.html" (admitted by prefix, NOT intended)
2 = "files/../etc/passwd" (admitted, path traversal)
```

The constraint set encodes:

```
admitted = key ∈ admitted_set (prefix mode: {0, 1, 2}; exact mode: {0})
intended = key == 0
unsafe = admitted AND NOT intended
```

Z3 discharges the unsafe predicate. SAT → at least one
admitted key is unintended; one query per key, labelled with
the key, shows which keys are concrete witnesses. UNSAT → every admitted key is intended.

A production-shaped model would parse the policy's Resource
pattern as a finite-state automaton (or use a Z3 binding with
string theory) and let Z3 enumerate over all strings matching
the prefix. The integer-enum encoding here keeps the Z3
mechanics legible without hiding behind the binding's
limitations.

## Where this fits

Phase C is the article in `channels/devto/`, which uses the
SAT model output (witness: `files/admin.html`) as the
demonstrated breach path and the UNSAT verdict as proof that
the remediation closes the *class* of attack, not just the
specific exploit.
