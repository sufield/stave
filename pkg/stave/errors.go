package stave

import (
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// ErrInvalidInput marks an error whose root cause is user input —
// a bad flag value, a missing required argument, an unsupported
// format. CLI commands consume this through the root command's
// exit-code shim (internal/cli/ui.ExitCode), which maps any error
// chain matching `errors.Is(err, ErrInvalidInput)` to exit code 2
// (ExitInputError).
//
// Defined in internal/core/contracts so both cli/ui and pkg/stave
// can reference the same sentinel without a circular dependency.
//
// Usage:
//
//	return fmt.Errorf("--format must be json (got %q): %w", format, stave.ErrInvalidInput)
//
// Callers: outside this repository, in stave-author, stave-collect, stave-forge, stave-grc, stave-reason, remediation.
var ErrInvalidInput = appcontracts.ErrInvalidInput

// ErrAttestationFailed marks an attestation verification failure —
// a tampered snapshot, a key mismatch, or an unsigned snapshot when
// --require-signed is set. The CLI exit-code shim maps this to exit 6
// (ExitAttestationFailed).
var ErrAttestationFailed = appcontracts.ErrAttestationFailed

// FixableError is an input problem the user can resolve: Fix says what to
// do and Reason why. The CLI exits 2 and prints both.
// Callers: outside this repository, in stave-author, stave-forge.
type FixableError = appcontracts.FixableError
