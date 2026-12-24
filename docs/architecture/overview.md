---
title: "Architecture Overview"
sidebar_label: "Architecture"
sidebar_position: 1
description: "Stave's internal architecture: pipeline stages, package map, trust boundaries, and command routing."
---

# Architecture Overview

Stave is a single static binary with no plugins, network or persistent state. All evaluation runs as a pure function: files in, findings out.

## Pipeline

```mermaid
flowchart TD
    obs["Observations (JSON)"] --> sv["Schema Validation<br/><i>Reject malformed input early</i>"]
    ctl["Controls (YAML)"] --> sv
    sv --> tb["Lifecycle Builder<br/><i>Sort snapshots, build per-asset<br/>lifecycles of safe/unsafe states</i>"]
    tb --> ev["Evaluator<br/><i>Match predicates, compute durations,<br/>apply thresholds, emit findings</i>"]
    ev --> ow["Output Writer<br/><i>JSON or text to stdout / --out file</i>"]
```

## Package Map

```
stave/
├── cmd/
│   ├── stave/              Entry point (main.go)
│   ├── commands.go         Registers every command (root.go: global flags, --sanitize)
│   ├── plan/               plan (pack/ and readiness/ are its helpers)
│   ├── apply/              apply; apply/lint/ is `stave lint`
│   ├── diff/               diff (snapshot, bundle, drift and assessment diffs)
│   ├── diagnose/           diagnose, diagnose trace|control|finding
│   ├── bisect/             diagnose bisect
│   ├── fingerprint/        diagnose fingerprint
│   ├── exempt/             exempt acknowledge|except|asset|list|remove
│   ├── enforce/            ci baseline, ci gate
│   └── cmdutil/            Shared flag, context and wiring helpers
│
├── pkg/stave/              Public Go library API (Apply, Gate, Validate, Explain, ...)
│
├── internal/
│   ├── core/               Domain logic: evaluation engine, predicates, assets,
│   │                       IAM/network/access analysis, SIR facts, reports, ports
│   ├── app/                Use cases wiring core to ports (eval, gate, diagnose,
│   │                       explain, gaps, readiness, validation, attestation, ...)
│   ├── adapters/           I/O: control and observation loaders, CEL, output
│   │                       (JSON/SARIF/text), baselines, exemptions, integrity
│   ├── cli/                CLI layer: ui/ (errors, output helpers) and ops/ (per-command logic)
│   ├── facade/             Implementation shared by pkg/stave and internal/cli/ops
│   ├── controls/           Control YAML catalog (embedded via controldata/)
│   ├── chains/             Compound chain definitions (embedded via chaindata/)
│   ├── schemas/            JSON Schemas (embedded by schemas/embed.go)
│   ├── contracts/          Schema validation (obs.v0.1, ctrl.v1, out.v0.1)
│   ├── sanitize/           --sanitize implementation and scrub profiles
│   └── platform/, util/    Crypto, fsutil, logging and small helpers
│
├── examples/               Runnable library and DuckDB examples
└── testdata/               Test fixtures and e2e scenarios
```

### Layer Rules

- **`internal/core/`** contains pure business logic with no file I/O and no CLI dependencies. Production code imports only other core packages and the small `platform/` and `util/` helpers.
- **`internal/app/`** orchestrates use cases by wiring domain logic to adapters. It has no direct dependencies on the adapter layer (enforced by architecture tests).
- **`internal/adapters/`** handle all I/O: reading files, parsing formats, writing output, filesystem operations.
- **`pkg/stave/`** is the public library API. It never imports `cmd/`, `internal/cli/`, `cobra` or `pflag`.
- **`internal/cli/`** is the CLI layer: `ui/` for errors and output helpers, `ops/<group>/` for per-command logic that is not part of the library API (acceptance files, baselines, gate rendering, diff, diagnose). It may use `pkg/stave`, `internal/facade` and the domain layers, and it never imports `cmd/` (`internal/cli/ops/boundary_test.go`).
- **`cmd/`** handles only CLI concerns: flag parsing, exit codes, error formatting. Production code in `cmd/` may import `pkg/stave`, `cmd/cmdutil`, `internal/cli/**`, the stdlib, CLI dependencies and three shared utilities (`platform/fsutil`, `platform/metadata`, `util/jsonutil`); `cmd/cmdutil` alone wires adapters. Enforced by `cmd/facade_ratchet_test.go` and the per-command `architecture_test.go` files.

## Trust Boundaries

```mermaid
flowchart LR
    snap["Snapshot Files<br/>(untrusted input)"]
    ctl["Control Files<br/>(trusted input)"]

    subgraph machine ["User Machine"]
        subgraph stave ["Stave Binary"]
            sv["Schema Validation<br/>(reject bad input)"]
            ev["Evaluator<br/>(closed DSL only)"]
        end
    end

    snap --> sv
    ctl --> ev
    sv --> ev

    stave --> out1["stdout<br/>(findings JSON)"]
    stave --> out2["stderr<br/>(errors, logs)"]
    stave --> out3["--out file<br/>(0600)"]

    style stave fill:none,stroke:#333
    style machine fill:none,stroke:#999
```

> **No network | No exec | No creds | No plugins**

**Input trust levels:**

| Input | Trust Level | Validation |
|-------|-------------|------------|
| Observation files | Untrusted | Full JSON Schema validation, `additionalProperties: false` |
| Control files | Trusted (user-authored or shipped) | YAML Schema validation, operator allowlist |
| CLI flags | Trusted (user-supplied) | Path normalization, bucket name validation |

**Output trust:**

All output is written with restricted permissions (`0700` dirs, `0600` files). Stdout/stderr are the primary output channels; file output only happens when `--out` is passed.

## Command Map

| Command | Entry Point | CLI logic | App Layer |
|---------|-------------|-----------|-----------|
| `plan` | `cmd/plan/` | `internal/cli/ops/apply` | `app/readiness/` |
| `lint` | `cmd/apply/lint/` | `internal/cli/ops/apply`, `ops/exempt` | `app/validation/`, `app/exempt/` |
| `apply` | `cmd/apply/` | `internal/cli/ops/apply` | `app/eval/` |
| `diff` | `cmd/diff/` | `internal/cli/ops/diff` | `app/snapshotdiff/`, `app/attestation/` |
| `diagnose` | `cmd/diagnose/` | `internal/cli/ops/diagnose` | `app/diagnose/`, `app/explain/`, `app/trace/` |
| `diagnose bisect` | `cmd/bisect/` | `internal/cli/ops/diagnose` | `app/bisect/` |
| `diagnose fingerprint` | `cmd/fingerprint/` | `internal/cli/ops/diagnose` | — |
| `exempt` | `cmd/exempt/` | `internal/cli/ops/exempt` | `app/exempt/` |
| `ci baseline`, `ci gate` | `cmd/enforce/` | `internal/cli/ops/ci` | `app/gate/` |

## Schema Lifecycle

1. Source-of-truth schemas live in `internal/schemas/<kind>/<version>/` (e.g., `observation/`, `control/`, `output/`).
2. `internal/schemas/embed.go` embeds them in place; `internal/contracts/schema`
   serves them under `embedded/<kind>/<version>/` paths.
3. A plain `go build` picks up every schema edit; there is no sync step.

Schema IDs use `urn:stave:schema:` (not HTTP URLs) to avoid implying network fetching.

## Further Reading

- [Data Flow and I/O](https://www.systeminvariant.dev/docs/explanation/data-flow) — per-command I/O model
- [Execution Safety](https://www.systeminvariant.dev/docs/explanation/execution-safety) — no-exec guarantees
- [Security Guarantees](https://www.systeminvariant.dev/docs/explanation/guarantees) — full guarantee inventory
