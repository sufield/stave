# Architecture

Stave follows Hexagonal Architecture. The dependency rule is enforced by `internal/app/architecture_dependency_test.go`.

## Layer Map

```
cmd/                 CLI entry points (Cobra). Extracts flags, wires adapters, delegates to app layer.
internal/
  core/              Domain model. Zero external dependencies. Business rules and types.
    usecase/         Use-case orchestration (Gate, Apply, Fix, Check, Trace) + port interfaces.
    evaluation/      Evaluation engine, findings, remediation, risk scoring.
    controldef/      Control definition types and parsing.
    asset/           Asset, Snapshot, Timeline, Delta.
    kernel/          Shared value types (ControlID, AssetType, Schema, Duration).
    ports/           Domain-level abstractions (Clock, Digester, Verifier).
  app/               Application services. Orchestrates domain + adapters.
    contracts/       App-layer port interfaces (ObservationRepository, ControlRepository).
    eval/            Evaluation pipeline (BuildDependencies, EvaluateRun, OutputPipeline).
    ...              One package per feature (diagnose, explain, fix, lint, securityaudit).
  adapters/          Infrastructure implementations. Talks to filesystem, AWS, git, etc.
    controls/        Control loaders (builtin embedded YAML, filesystem YAML).
    observations/    Observation file loaders.
    output/          Output formatters (JSON, text, SARIF, Markdown).
    baseline/        Baseline comparison adapter.
    gate/            CI gating adapter (findings counter, baseline comparer).
    ...              One package per external concern.
  platform/          OS-level utilities (crypto, fsutil, logging). No domain knowledge.
  cli/               CLI infrastructure (UI runtime, progress bars, error formatting).
```

## Non-Goals

Stave reads a snapshot, decides, and explains the decision. It does not:

1. **Collect.** No cloud API calls, no credentials. `obs.v0.1` is the input boundary.
2. **Remediate.** Findings carry the fix as data. Stave never applies it.
3. **Track work.** No tickets, team routing, assignment or workflow state.
4. **Analyze history for management.** No forecasts, scorecards, scores,
   posture trends or remediation deadlines (SLAs) in core. How long a state
   may stay unsafe (`--max-unsafe`) and before/after comparison (`stave
   diff`) are core, because they decide the verdict.
5. **Count or rank.** The output carries rows, not totals or priorities.
   Aggregate `--format json` downstream, for example with DuckDB.
6. **Write executive prose.** Core explains one finding to one engineer.
   Reports for other readers are built from `out.v0.1`.

Standard formats (today SARIF) are allowed as pure serializers: they add no
judgment that is not already in the evaluation result.

A proposed feature belongs outside core if it can be written using only
`out.v0.1`.

Two tests hold the line. [`cmd/persona_map_test.go`](../cmd/persona_map_test.go)
guards the CLI's commands, and
[`pkg/stave/api_ratchet_test.go`](../pkg/stave/api_ratchet_test.go) guards
the library: the exported surface of `pkg/stave` can only shrink, and a new
export must be added to its list by hand.

## Verifier, not actor

Stave reads an artifact and returns a verdict with its evidence. It never
changes the cloud, never holds credentials and never calls a cloud API.
Collection happens before it (a collector writes raw data, a transform
writes `obs.v0.1`); remediation happens after it, by people or tools that
read `out.v0.1`. Because Stave only reads files it is handed, the same
inputs always give the same output, and anyone can re-run it to check a
finding.

## Embedding Stave in Go

Try a scenario with the CLI first; then call the same engine in-process
through `pkg/stave`. The CLI commands are thin wrappers over it, so the
library and the CLI agree on every verdict.

```go
out, err := stave.ApplyJSON(ctx, stave.Config{Snapshot: snapshot}) // obs.v0.1 in, out.v0.1 out
gate, err := stave.Gate(ctx, stave.GateConfig{
    Policy:     stave.GateFailOnAnyViolation,
    Evaluation: bytes.NewReader(out),
})
```

- `Config.Snapshot` takes an `io.Reader`, so nothing touches disk;
  `Config.SnapshotsDir` reads a directory of snapshots instead.
- `ApplyJSON` returns the bytes `stave apply --format json` writes,
  validated against the output schema; `Apply` returns typed values.
- Load the JSON into SQLite or DuckDB for counting, grouping and trends.
- The library pulls in no CLI, network, process or cloud SDK code:
  [`architecture/embeddable_deps_test.go`](../architecture/embeddable_deps_test.go)
  fails if `pkg/stave` or `internal/core` ever reach cobra, pflag,
  `net/http`, `os/exec`, `html/template` or the AWS SDK.

See [`pkg/stave/example_test.go`](../pkg/stave/example_test.go).

## Dependency Rule

Dependencies point inward. Outer layers depend on inner layers.

```
cmd/  --->  adapters/  --->  app/  --->  core/
                |                          ^
                |      (implements)        |
                +--- ports/interfaces -----+
```

- `cmd/` depends on `adapters/`, `app/`, and `core/`
- `adapters/` depends on `app/contracts` (port interfaces) and `core/`
- `app/` depends on `core/`
- `core/` depends on nothing — it is the innermost layer

Enforced by `internal/app/architecture_dependency_test.go`.

## Where to Find Things

| Looking for... | Look in... |
|---|---|
| What the tool does (use cases) | `internal/core/usecase/` |
| How evaluation works | `internal/core/evaluation/engine/` |
| Control definitions and parsing | `internal/core/controldef/` |
| Port interfaces (domain) | `internal/core/usecase/` (use-case ports) and `internal/core/ports/` (Clock, Digester) |
| Port interfaces (app) | `internal/app/contracts/` |
| Adapter implementations | `internal/adapters/` |
| CLI command registration | `cmd/commands.go` (`WireCommands()`) |
| Dependency wiring | `cmd/cmdutil/compose/infra.go` (`Provider`) |

## Pipeline Processing Order

The evaluation pipeline processes stages in this order:

1. Snapshot ingestion (observation schema normalization)
2. Fact extraction (boolean field computation by collectors)
3. CEL predicate evaluation per control per asset
4. Chain detection via threshold logic (DetectChains)
5. Graph construction via pre/postcondition matching
6. Datalog transitive reachability (Soufflé)
7. Distance classification (partial conjunction evaluator)
8. Implicit dependency annotation
9. Choke point analysis + severity elevation

This order is the triangular matrix order from the Axiomatic
Design analysis: each stage consumes only the outputs of
earlier stages. Reordering stages violates
the Independence Axiom (Axiom 1) and introduces circular
dependencies that break deterministic evaluation.

Reference: `docs-internal/architecture/axiomatic-design.md`

## Design Rationale: Four Reasoning Engines

Stave uses four reasoning engines:

| Engine | Computation class | What it answers |
|---|---|---|
| CEL | Local predicate (per-resource) | "Is this resource misconfigured?" |
| Datalog (Soufflé) | Transitive closure (global graph) | "Can this role reach that resource?" |
| Z3 (SMT) | Satisfiability (semantic equivalence) | "Is this control version equivalent to the previous?" |
| Lean 4 | Theorem proving (formal verification) | "Is the engine's logic provably correct?" |

The first three are runtime engines. Lean 4 is the verification
layer that proves properties about them (CEL type safety, IAM
reachability soundness, network invariants, cross-account trust,
composition, KMS). The catalog is exported for it by `make export-for-lean`.
Formalization domains: `docs-internal/lean4-*/`.

Each engine serves a distinct functional requirement that the
others cannot satisfy. The Information Axiom (Axiom 2)
confirms this is the minimum set; removing any engine loses
a capability no other engine can provide.

## Command Trace: `stave apply`

1. `cmd/stave/main.go` -- entry point
2. `cmd/root.go` -- creates Cobra root, calls `WireCommands()`
3. `cmd/commands.go` -- registers `apply.NewApplyCmd(provider)`
4. `cmd/apply/cmd.go` -- defines flags, `PreRunE` resolves config, `RunE` calls `runApply()`
5. `cmd/apply/run.go` -- extracts `cobraState` (Cobra-free boundary), dispatches by mode
6. `cmd/apply/deps.go` -- `Builder.Build()` assembles adapters from factories
7. `internal/app/eval/build.go` -- `BuildDependencies()` assembles evaluation pipeline
8. `internal/app/eval/workflow.go` -- `AuditWorkflow.PerformAssessment()` loads artifacts, calls engine
9. `internal/core/evaluation/engine/assessor.go` -- engine `Assessor` (core domain evaluation)
10. `internal/app/eval/evaluation_output.go` -- `OutputPipeline.Run()` marshals and writes results
