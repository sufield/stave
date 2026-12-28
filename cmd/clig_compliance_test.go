package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
)

// TestCligCompliance verifies that all Stave commands follow CLIG.dev
// guidelines: help quality, flag conventions, exit code documentation,
// and output format support.
//
// Walks 50+ commands and runs many structural checks per command, so
// it dominates the cmd package test time. Skip under -short so
// `make test-fast` stays in the sub-minute range. Run via `make test`
// (or drop -short) before merging.
func TestCligCompliance(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: walks 50+ commands; run without -short for full coverage")
	}
	// Read-only walk: use the cached root so multiple compliance-style
	// tests in this package share one wiring pass instead of each
	// calling NewApp().
	root := GetTestRootCmd()

	// Walk the full command tree (including nested subcommands).
	var commands []*cobra.Command
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		commands = append(commands, cmd)
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	for _, child := range root.Commands() {
		walk(child)
	}

	for _, cmd := range commands {
		name := cmd.CommandPath()

		// Skip group headers (no Run function) and built-in helpers.
		if cmd.RunE == nil && cmd.Run == nil && !cmd.HasSubCommands() {
			continue
		}
		// Skip pure group parents that only exist to hold subcommands.
		if (cmd.RunE == nil && cmd.Run == nil) && cmd.HasSubCommands() {
			continue
		}

		t.Run(name, func(t *testing.T) {
			t.Run("has_long_description", func(t *testing.T) {
				if strings.TrimSpace(cmd.Long) == "" {
					t.Errorf("%s: missing Long description (CLIG: every command needs a detailed help)", name)
				}
			})

			t.Run("long_starts_with_verb", func(t *testing.T) {
				long := strings.TrimSpace(cmd.Long)
				if long == "" {
					t.Skip("no Long description")
				}
				// First word should be capitalized (verb phrase).
				first, _, _ := strings.Cut(long, " ")
				if first != "" && first[0] >= 'a' && first[0] <= 'z' {
					t.Errorf("%s: Long description should start with a capitalized verb, got %q", name, first)
				}
			})

			t.Run("documents_exit_codes", func(t *testing.T) {
				// Only leaf commands that execute logic need exit code docs.
				if cmd.RunE == nil && cmd.Run == nil || cmd.Annotations[cmdutil.AnnotationGroup] != "" {
					t.Skip("group command")
				}
				long := strings.TrimSpace(cmd.Long)
				if long == "" {
					t.Skip("no Long description")
				}
				if !strings.Contains(strings.ToLower(long), "exit") {
					t.Errorf("%s: Long description should document exit codes", name)
				}
			})

			t.Run("has_examples", func(t *testing.T) {
				if cmd.RunE == nil && cmd.Run == nil || cmd.Annotations[cmdutil.AnnotationGroup] != "" {
					t.Skip("group command")
				}
				if strings.TrimSpace(cmd.Example) == "" {
					t.Errorf("%s: missing Example (CLIG: show realistic usage)", name)
				}
			})

			t.Run("silence_usage_set", func(t *testing.T) {
				// Commands should not dump usage on every error.
				if cmd.RunE == nil {
					t.Skip("no RunE")
				}
				if !cmd.SilenceUsage {
					t.Errorf("%s: SilenceUsage should be true (errors should not print usage)", name)
				}
			})

			t.Run("silence_errors_set", func(t *testing.T) {
				if cmd.RunE == nil {
					t.Skip("no RunE")
				}
				if !cmd.SilenceErrors {
					t.Errorf("%s: SilenceErrors should be true (errors rendered by executor)", name)
				}
			})

			t.Run("format_flag_if_data_command", func(t *testing.T) {
				if !isDataCommand(cmd) {
					t.Skip("not a data command")
				}
				f := cmd.Flags().Lookup("format")
				if f == nil {
					f = cmd.InheritedFlags().Lookup("format")
				}
				if f == nil {
					t.Errorf("%s: data-producing command lacks --format flag", name)
				}
			})
		})
	}
}

// TestCligGlobalFlags verifies root-level flags required by CLIG.dev.
func TestCligGlobalFlags(t *testing.T) {
	// Read-only inspection of root flags; cached instance is fine.
	root := GetTestRootCmd()

	// help and version are managed by Cobra itself (not in PersistentFlags).
	if !root.Flags().HasFlags() && root.PersistentFlags().Lookup("help") == nil {
		// Cobra always registers --help; this is a sanity check.
		t.Error("root command missing --help (Cobra should register this)")
	}
	if root.Version == "" {
		t.Error("root command has empty Version (CLIG: --version must print version)")
	}

	requiredGlobals := []struct {
		name string
		why  string
	}{
		{"quiet", "CLIG: --quiet suppresses non-essential output"},
		{"verbose", "CLIG: -v enables verbose/debug output"},
		{"no-color", "CLIG: --no-color disables ANSI output"},
	}

	for _, rf := range requiredGlobals {
		t.Run(rf.name, func(t *testing.T) {
			f := root.PersistentFlags().Lookup(rf.name)
			if f == nil {
				f = root.Flags().Lookup(rf.name)
			}
			if f == nil {
				t.Errorf("root command missing --%s flag (%s)", rf.name, rf.why)
			}
		})
	}
}

// isDataCommand returns true for commands that produce multi-format output
// (text + JSON or text + JSON + SARIF). These should have --format.
// JSON-only inspection commands are excluded — they always output JSON by
// design and don't need a format switch.
func isDataCommand(cmd *cobra.Command) bool {
	multiFormatCommands := map[string]struct{}{
		"stave apply":                {},
		"stave plan":                 {},
		"stave lint":                 {},
		"stave diff":                 {},
		"stave diagnose":             {},
		"stave diagnose control":     {},
		"stave diagnose bisect":      {},
		"stave diagnose fingerprint": {},
		"stave ci gate":              {},
	}
	_, ok := multiFormatCommands[cmd.CommandPath()]
	return ok
}
