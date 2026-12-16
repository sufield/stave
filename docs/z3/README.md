# How Stave Uses Z3

Stave writes SMT-LIB v2 for the Z3 solver (or cvc5, yices) to check
cloud configuration safety properties. Stave never runs a solver: it
prints the SMT-LIB and you pipe it in. There are two kinds of query:
**policy reasoning** (IAM queries) and **universal property evaluation**.

**Tested solver:** Z3 5.5.0 (`z3 -in`). Building Stave needs no Z3
headers, no libz3 and no cgo: `CGO_ENABLED=0 go build ./...` builds
everything, and the Stave module has no solver dependency.

## Two Integration Modes

### 1. IAM Queries (Pipe)

Stave writes each IAM query as one SMT-LIB v2 document on stdout and
starts no solver; pipe it into `z3 -in`, `cvc5` or `yices-smt2`.

**Pipeline:**

```
Observations + Controls
        │
        ▼
  stave.Apply()          ← CEL evaluation engine
        │
        ├── ExportPolicies()   → resource/KMS/trust policies
        ├── ExportGraph()      → asset relationships
        └── ExportInvariants() → control predicate trees
                │
                ▼
      smtquery.Compile()       → Model (SMT-LIB terms per statement)
                │
                ▼
      smtquery.Write()         → SMT-LIB document → | z3 -in
```

**Entry point:** `pkg/stave/export_smt.go` → `ExportSMT(ctx, w, ExportSMTConfig)`.

**Writer** (`internal/adapters/smtquery/`):
- Declares sorts Principal, Action, Resource and one constant per value
  seen in the policies (`|p:<arn>|`, `|a:<action>|`, `|r:<arn>|`).
- Asserts the constants of each sort `distinct`, so two ARNs are never
  the same value. A bare account ID in a policy is written as that
  account's root ARN first, since IAM treats them as one principal.
- Defines each policy statement, and the combined `access`, as a
  function of principal, action, resource and whether a resource of
  unknown account is assumed to share the principal's account
  (`principal ∧ action ∧ resource ∧ condition` match), so reachability
  and choke-point check every hop of a role chain
  (`sts:AssumeRole` on the next role) and not only the last one.
- Models identity policies (`identity.policies_json` on IAM users and
  roles). Their Allow statements grant only within the identity's own
  account, and never the assumption of a role that has a trust policy;
  across accounts a request also needs the resource's policy. A
  resource's account comes from its ARN or, for S3 buckets, whose ARNs
  have none, from `storage.account` in the snapshot.
- When the snapshot doesn't record the account of the queried resource,
  adds one more block, labelled "Stave can't tell whether <resource> is
  in the same account as <principal>". sat on that block means an
  identity policy permits the request only if they share an account, so
  the answer is indeterminate; record the account at `storage.account`
  to decide it.
- Precedes every `(check-sat)` with an `(echo)` label that says what sat
  and unsat mean.
- Refuses snapshot values containing `|` or `\`, which have no SMT-LIB
  symbol form.

| Query | Question | SAT means |
|-------|----------|-----------|
| `compatibility` | Can principal X perform action Y on resource Z? | Access is possible |
| `reachability` | Can principal X reach resource Y through role assumption chains? (one block per chain) | Attack path exists |
| `conflict` | Do any Allow and Deny statements overlap? | Policy contradiction found |
| `choke-point` | Which single Allow statement, removed, breaks every path? (one block per statement) | unsat on a block = that statement is a choke point |
| `invariant` | Is a control's unsafe condition reachable for ANY input? | Violation is possible |

### 2. Universal Property Evaluation (Pipe)

No CGO, and Stave starts no solver. `stave export smt --query universal`
writes one SMT-LIB document to stdout; you pipe it into z3, cvc5 or yices.

**Pipeline:**

```
Observations
        │
        ▼
  LoadAssetsFromDir()
        │
        ▼
  GenerateGrounding()    ← asset properties → SMT-LIB assertions
        │                   (declare-const, assert predicates,
        │                    forall closure over known universe)
        ▼
  WriteSMT()             ← for each *.smt2 formula:
        │                   1. Read formula template
        │                   2. Insert grounding assertions
        │                   3. Write a labelled block:
        │                      (echo "U28 grounded=3") ... (check-sat)
        │                      blocks separated by (reset)
        ▼
  stdout  ──pipe──▶  z3 -in   ← prints each label, then sat/unsat
```

sat means the universal is violated; unsat means it holds. A block with
`grounded=0` is marked vacuous: no asset was in scope, so unsat proves
nothing.

**Entry point:** `pkg/stave/prove_universal.go` → `ExportUniversalSMT(ctx, w, cfg)`.
Library users who want verdicts in Go can call `ProveUniversal` with their
own `Solver` function; Stave never supplies one.

**Universals** (U26–U33): cross-cutting security properties that must
hold across all assets of a given type.

| ID | Property |
|----|----------|
| U26 | Service-level logging enabled |
| U27 | Endpoint authentication required |
| U28 | Deletion protection enabled |
| U29 | Backup configured |
| U30 | No plaintext secrets in config |
| U31 | Version currency maintained |
| U32 | IMDSv2 enforced on compute |
| U33 | Required security services enabled |

**sat = violation** (a counterexample exists), **unsat = property holds**
(no assignment of the grounded universe violates the property).

**Grounding** (`internal/app/universals/grounding.go`): translates
observation assets into Z3 constants with predicate truth values, plus a
`forall` closure that bounds the universe to exactly the observed assets
(closed-world assumption at the asset level).

## SIR as Z3 Input Format

`stave export sir --format smt2` serializes the Stave Intermediate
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

## Development Check: CEL vs Reference Equivalence

`internal/tools/semantic-diff` compares the CEL evaluator with an
independent reference evaluator on generated test vectors. With
`-emit-smt` it writes one query per control asking whether the two can
disagree on any input:

```bash
# doctest:skip — requires a solver
go run ./internal/tools/semantic-diff -emit-smt | z3 -in
```

Each block prints `<control>: sat = DIVERGE ..., unsat = EQUIV ...`
followed by the answer. Its tests pin the emitted queries and the answers
recorded from Z3 5.5.0 (`internal/tools/semantic-diff/testdata/`), so
`go test` runs no solver.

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
cmd/export/smt.go    CLI entry point (stave export smt)
pkg/stave/
  export_smt.go      Facade — IAM queries as SMT-LIB text
  prove_universal.go Facade — universal checks as SMT-LIB text
internal/
  adapters/smtquery/ Policy exports → SMT-LIB IAM queries
  app/universals/    Universal formulas + grounding → SMT-LIB
  core/smtlib/       SMT-LIB quoting rules shared by every writer
  core/sirfacts/
    facts.go         SerializeSMT2() — SIR → SMT-LIB export
```

## CLI Reference

```bash
# doctest:skip — requires observation fixtures and a solver
# IAM queries: export, then pipe into any SMT-LIB solver
stave export smt -o observations --query compatibility \
  --principal arn:aws:iam::123:role/X --action s3:GetObject \
  --resource arn:aws:s3:::bucket | z3 -in

stave export smt -o observations --query reachability \
  --principal arn:aws:iam::123:user/attacker \
  --resource arn:aws:s3:::sensitive | z3 -in

stave export smt -o observations --query conflict | z3 -in
stave export smt -o observations --query choke-point \
  --principal ... --resource ... | z3 -in
stave export smt -o observations --query invariant --invariant CTL.S3.PUBLIC.001 | z3 -in

# Universal properties: export, then pipe into any SMT-LIB solver
stave export smt --query universal -o observations \
  --formulas formulas/ --grounding-map grounding-map.yaml | z3 -in
```

```bash
# doctest:skip — requires observation fixtures
# SIR as SMT-LIB (facts for external solver)
stave export sir -o observations --format smt2
```
