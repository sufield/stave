package cmd

import "testing"

func TestWireCommands_NoError(t *testing.T) {
	_, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp() failed: %v", err)
	}
}

func TestWireCommands_CommandCount(t *testing.T) {
	root := GetTestRootCmd()
	got := len(root.Commands())
	// Update this constant when adding or removing a root command.
	// This is intentional friction to ensure awareness of tree changes.
	// 56 includes the hidden gen-man command (man-page generation).
	// 57 after adding `compliance`.
	// 58 after adding `pack` (concern packs — list/show + apply --pack).
	// 59 after adding `discover` (service-keyed pack lookup → collection manifest).
	// 60 after adding `plan` (coverage preview by service × severity).
	// 61 after adding `transform` (raw AWS snapshots → obs.v0.1, built-in jq).
	// 62 after promoting `catalog` to top-level (was capabilities-only).
	// 63 after adding `services` (AWS service registry).
	// 64 after adding `scan` (service-grouped evaluation pipeline).
	// 63 after removing `scan` — its logic moved to `apply --auto`.
	// 64 after adding `prove` (Z3 SMT formal verification).
	// 65 after adding `recommend` (template recommendation engine).
	// 66 after adding `template` (init/new/verify/eject subcommands).
	// 67 after adding `render` (JSON data + Go template = output).
	// 68 after adding `toolmap` (offensive tool prerequisite mapping).
	// 67 after moving `export sir` under `export sir` (no top-level alias).
	// 66 after moving `export controls` under `export controls`.
	// 65 after moving `schemas` under `contract schemas`.
	// 64 after removing top-level `packs` (pack list/show already exist).
	// 63 after moving `path` under `graph path`.
	// 62 after moving `toolmap` under `map attack`.
	// 61 after removing top-level `diff` (split into `snapshot compare` + `controls diff`).
	// 62 after adding `network enumerate`.
	// 63 after adding `iam`.
	// 61 after moving `lint` (artifact) and `fmt` under `controls`.
	// 60 after removing `transform` (extractor logic migrated to Lean 4).
	// 59 after moving `iam preflight` to its own CLI, projects/stave-preflight;
	// 58 after moving `forge` to projects/stave-forge.
	// 57 after removing `prove` (its queries moved to `export smt`).
	// 56 after removing `enforce` (PAB Terraform / SCP JSON generation).
	// 55 after removing `generate` (dev-only observation scaffolding).
	// 49 after removing alias, config, render, status, features and doctor.
	// 43 after moving contract, coverage, discover, gaps, sanitize and vet
	//    to projects/stave-collect.
	// 41 after moving network and permissions to projects/stave-reason.
	// 12 after merging into fewer verbs: readiness and pack into plan,
	//    snapshot into diff --drift, explain/bisect/fingerprint into
	//    diagnose, capabilities into version.
	const want = 10
	if got != want {
		t.Errorf("root command count = %d, want %d; update this constant if a command was added/removed", got, want)
	}
}
