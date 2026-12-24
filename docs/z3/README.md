# How Stave Uses Z3

Stave can write its facts as SMT-LIB v2 for the Z3 solver (or cvc5,
yices). Stave never runs a solver: it prints the SMT-LIB and you pipe it
in, with your own query appended.

**Tested solver:** Z3 5.5.0 (`z3 -in`). Building Stave needs no Z3
headers, no libz3 and no cgo: `CGO_ENABLED=0 go build ./...` builds
everything, and the Stave module has no solver dependency.

## SIR as Z3 Input Format

`stave-reason export sir --format smt2` serializes the Stave Intermediate
Representation as SMT-LIB v2.

**Location:** `internal/core/sirfacts/facts.go` → `SerializeSMT2()`.

**Output structure:**

```smt2
; Stave SIR facts export — SMT-LIB v2
(set-logic ALL)

; --- Predicate definitions ---
(define-fun has_encryption ((x String) (y String)) Bool
  (and (= x "arn:aws:s3:::my-bucket") (= y "AES256")))
(define-fun public_access_enabled ((x String) (y String)) Bool false)
...

; --- Facts ---
;; fact_id: 3f2a...
;; fact: has_encryption "arn:aws:s3:::my-bucket" "AES256"
...
```

**Closed world, always:** each predicate is a quantifier-free
`define-fun` that is true only for the exported pairs, so `unsat`
is a sound negative proof. There is no open-world mode and no flag.

The SMT2 export is a **facts-only file**. Append your query before invoking
the solver: `cat sir.smt2 my-query.smt2 | z3 -in`.

## Z3 Proof Examples

The `examples/` directory contains 13 proof scenarios in
`*/smtprove/` subdirectories. Each is a Go program in the Stave module
that starts no solver:

1. Reads the scenario's observation fixtures.
2. Writes the security property under test as SMT-LIB, one labelled
   `(check-sat)` per question, plus one query per witness candidate.
3. Leaves solving to the pipe: `go run ./examples/<example>/smtprove | z3 -in`.

`examples/lib/check-smtprove.sh` runs every scenario through `z3` and
compares the answers with the outputs recorded from Z3 5.5.0 in each
example's `expected/` folder.

These validate Stave controls against real-world vulnerability patterns
(IAM privilege escalation, S3 cross-account replication, API Gateway
scoped deny, CloudTrail stop-logging, Cognito self-registration, etc.).

## Architecture

```
internal/
  core/smtlib/       SMT-LIB quoting rules shared by every writer
  core/sirfacts/
    facts.go         SerializeSMT2() — SIR → SMT-LIB export
```

## CLI Reference

```bash
# doctest:skip — requires observation fixtures
# SIR as SMT-LIB (facts for external solver)
stave-reason export sir -o observations --format smt2
```
