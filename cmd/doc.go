// Package cmd implements the Stave command-line interface using [cobra.Command].
//
// All commands ship in a single binary. [WireCommands] registers the
// command tree: plan, lint, apply, diff, diagnose (bisect, control,
// finding, fingerprint, trace), exempt, ci (baseline, gate), search,
// version and completion.
//
// # Exit Codes
//
//   - 0: Success
//   - 2: Input error (invalid flags, parse failure)
//   - 3: Violations detected (apply command)
//   - 4: Internal error
//   - 130: Interrupted (SIGINT)
package cmd
