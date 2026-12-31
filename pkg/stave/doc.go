// Package stave is the programmatic entry point for running Stave's
// control evaluation. It exposes the canonical use cases — Apply,
// Gate, Diff — as typed Go APIs that the ./stave CLI is itself a
// thin wrapper over.
//
// # When to use
//
// Use this package when a Go program needs the output of `stave apply`
// or `stave ci gate` without shelling out and parsing JSON. Consumers get
// typed [Finding], [Issue], [Assessment], [ControlID], [AssetID],
// [Classification], [Severity] and [GateResult] values; they do not
// marshal or unmarshal anything.
//
// Stave computes no scores, trends or forecasts. Feed the typed results,
// or `stave apply --format json`, to a tool built for that, such as
// DuckDB (see examples/duckdb-trends).
//
// # When not to use
//
// Shell users want the `./stave ...` CLI. Non-Go consumers (scripts,
// other languages) want the CLI's JSON output over stdout. This
// package is Go-only.
//
// # Basic usage
//
//	cfg := stave.Config{
//		SnapshotsDir: "./observations",
//		// ControlSources empty → use the embedded builtin catalog.
//		// To run your own controls beside it:
//		// ControlSources: []string{stave.Builtin, "./my-controls"},
//		// ChainSources does the same for chains.
//		// MaxUnsafe zero → project default.
//		// EvalTime zero → real current time.
//	}
//	a, err := stave.Apply(context.Background(), cfg)
//	if err != nil {
//		return err
//	}
//	for _, f := range a.Findings {
//		if f.Classification == stave.StateAssertion {
//			fmt.Println(f.ControlID, f.AssetID, f.Severity)
//		}
//	}
//
//	// Gate a CI pipeline against the artifact.
//	g, _ := stave.Gate(ctx, stave.GateConfig{
//		Policy:         stave.GateFailOnAnyViolation,
//		EvaluationPath: "out/evaluation.json",
//	})
//	if !g.Passed {
//		os.Exit(3)
//	}
//
// # Library and CLI
//
// This package is the library API: the use cases a Go program needs.
// CLI-only logic (acceptance-file editing, baselines, gate rendering,
// bundle diffs, diagnose, bisect) lives in internal/cli/ops and is not
// public. The CLI calls this package for every use case listed below.
//
// # Public API surface (today)
//
// Every function below corresponds to one user intent. Adding a
// function that does not is a smell; it probably belongs in
// internal/.
//
//	Apply              — run an evaluation over a snapshot directory.
//	ApplyJSON          — the same evaluation as validated out.v0.1 bytes.
//	Gate               — apply a CI failure policy to an evaluation.
//	Validate           — check controls and observations without evaluating.
//	Builtin            — the ControlSources and ChainSources entry for the embedded catalog (const).
//	BuiltinControls    — the embedded control catalog.
//	Readiness          — control fire/blocked forecast + action plan.
//	DiffAssessments    — new/resolved findings between two assessments.
//	LoadAssessment     — read a saved `stave apply --format json` file.
//	LoadAcceptance     — read the file that `stave exempt` writes.
//	LoadSnapshots      — read observation snapshots from a directory.
//	ObservationSchemaVersion — the obs.v0.1 schema_version string (const).
//	ControlSchemaVersion — the ctrl.v1 dsl_version string (const).
//
// See docs/architecture/overview.md 'Layer Rules' for what cmd/,
// internal/cli and this package may import.
//
// # The standard pattern
//
// Every use case in this package follows the same shape:
//
//  1. A Config struct (Apply: [Config]; Gate:
//     [GateConfig]) carries the inputs. Required fields are
//     documented; zero values default sensibly. CLI flags map 1:1
//     to Config fields where possible.
//
//  2. A Result struct (Apply: [Assessment];
//     Gate: [GateResult]) carries the outputs. Domain types are
//     re-aliased from internal packages where the wire format is
//     stable; otherwise the result is mirrored to keep the public
//     API independent of engine refactors.
//
//  3. The function is `Verb(ctx, cfg) (*Result, error)`. Adapters
//     are wired internally — the library is responsible for
//     instantiating loaders, evaluators, and any other ports
//     the Verb requires.
//
//  4. Pure operations (no I/O) take only a Config and return the
//     Result; orchestration operations (with I/O) accept a context
//     for cancellation. Apply and Gate orchestrate.
//
// Every use case follows the same `Verb(ctx, cfg) (*Result, error)`
// shape — consumer code that knows one knows them all.
//
// # Consumers outside this module
//
// Declarations that other modules in the monorepo call (stave-author,
// stave-collect, stave-forge, stave-grc, stave-preflight, stave-reason,
// stave-utils tools, ...) end their doc comment with
// "Callers: outside this repository, in <tool>[, <tool>]." naming each
// tool's folder (a stave-utils tool by its own folder, never stave-utils).
// Code with that marker is library API for those tools, not dead code, even
// when nothing in this module calls it. Keep the list current when a tool
// starts or stops using a declaration.
package stave
