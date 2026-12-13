// Package ui provides error envelope format, exit code mapping, and user-facing output helpers.
package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// Exit codes following the platform contract.
const (
	ExitSuccess           = 0   // No issues
	ExitSecurity          = 1   // Security-audit gating failure
	ExitInputError        = 2   // Invalid input, flags, or schema validation failure
	ExitViolations        = 3   // Evaluation completed with findings/diagnostics
	ExitInternal          = 4   // Unexpected internal error
	ExitIndeterminate     = 5   // No findings but indeterminate results exist (data gaps)
	ExitAttestationFailed = 6   // Attestation verification failed (tampered or unsigned when required)
	ExitInterrupted       = 130 // Interrupted by SIGINT (Ctrl+C)
)

// ErrorCode is a stable string identifier for categories of failures.
type ErrorCode string

// CodeIOError and related constants.
const (
	// CodeIOError constants.
	CodeIOError               ErrorCode = "IO_ERROR"
	CodeParseError            ErrorCode = "PARSE_ERROR"
	CodeSchemaError           ErrorCode = "SCHEMA_ERROR"
	CodeInternalError         ErrorCode = "INTERNAL_ERROR"
	CodeInvalidInput          ErrorCode = "INVALID_INPUT"
	CodeMissingRequired       ErrorCode = "MISSING_REQUIRED"
	CodeViolationsFound       ErrorCode = "VIOLATIONS_FOUND"
	CodeDiagnostics           ErrorCode = "DIAGNOSTICS_FOUND"
	CodeSecurityAuditFindings ErrorCode = "SECURITY_AUDIT_FINDINGS"
	// CodeInterrupted is the telemetry code for an operator-initiated
	// or context-cancelled interrupt. Distinct from CodeInternalError
	// so dashboards can separate "user pressed Ctrl-C" from "engine
	// crashed mid-run" — the previous shape collapsed both into
	// INTERNAL_ERROR, inflating the apparent crash rate.
	CodeInterrupted ErrorCode = "INTERRUPTED"
)

// Sentinel errors used for logic-based exit code mapping. The
// validation-related sentinels are aliased from app/contracts so
// the validation package can return them from Report.ExitError
// without importing cli/ui (a hex-arch violation); errors.Is checks
// against either name continue to work.
var (
	ErrViolationsFound       = appcontracts.ErrViolationsFound
	ErrValidationWarnings    = appcontracts.ErrValidationWarnings
	ErrValidationFailed      = appcontracts.ErrValidationFailed
	ErrDiagnosticsFound      = errors.New("diagnostics found")
	ErrSecurityAuditFindings = errors.New("security audit findings")
	ErrIndeterminateOnly     = errors.New("indeterminate results only")
	ErrAttestationFailed     = appcontracts.ErrAttestationFailed
	ErrInterrupted           = errors.New("interrupted")
	ErrInternal              = errors.New("internal error")
)

// ErrorInfo contains human-readable and machine-readable error details.
type ErrorInfo struct { //nolint:errname // ErrorXxx is intentional — this is error metadata, not an XxxError
	Code     ErrorCode         `json:"code"`
	Title    string            `json:"title,omitempty"`
	Message  string            `json:"message"`
	Action   string            `json:"action,omitempty"`
	URL      string            `json:"url,omitempty"`
	Evidence map[string]string `json:"evidence,omitempty"`
}

// Error implements the standard error interface.
func (e *ErrorInfo) Error() string {
	if e == nil {
		return ""
	}
	if e.Title != "" {
		return fmt.Sprintf("[%s] %s: %s", e.Code, e.Title, e.Message)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// UserError wraps an error caused by user input that should exit with code 2.
type UserError struct{ Err error }

func (e *UserError) Error() string { return e.Err.Error() }
func (e *UserError) Unwrap() error { return e.Err }

// ExitCode derives the standard exit code from an error chain.
func ExitCode(err error) int {
	if err == nil {
		return ExitSuccess
	}

	switch {
	case errors.Is(err, ErrInterrupted), errors.Is(err, context.Canceled):
		return ExitInterrupted
	case errors.Is(err, ErrViolationsFound), errors.Is(err, ErrDiagnosticsFound):
		return ExitViolations
	case errors.Is(err, ErrIndeterminateOnly):
		return ExitIndeterminate
	case errors.Is(err, ErrValidationWarnings), errors.Is(err, ErrValidationFailed):
		return ExitInputError
	case errors.Is(err, appcontracts.ErrInvalidInput):
		return ExitInputError
	case errors.Is(err, appcontracts.ErrFailingTests):
		return ExitViolations
	case errors.Is(err, ErrAttestationFailed):
		return ExitAttestationFailed
	case errors.Is(err, ErrSecurityAuditFindings):
		return ExitSecurity
	case errors.Is(err, ErrInternal):
		return ExitInternal
	}

	if _, ok := errors.AsType[*UserError](err); ok {
		return ExitInputError
	}

	// Unknown errors are internal failures — if we can't classify it,
	// it's not a user input problem.
	return ExitInternal
}

// NewErrorInfo creates an ErrorInfo with the given code and message.
func NewErrorInfo(code ErrorCode, message string) *ErrorInfo {
	return &ErrorInfo{
		Code:    code,
		Message: message,
	}
}

// --- Builder Methods ---

// WithTitle adds a short error title.
func (e *ErrorInfo) WithTitle(t string) *ErrorInfo {
	if e != nil {
		e.Title = t
	}
	return e
}

// WithAction adds an action suggestion to the error.
func (e *ErrorInfo) WithAction(a string) *ErrorInfo {
	if e != nil {
		e.Action = a
	}
	return e
}

// WithURL adds a URL with more information.
func (e *ErrorInfo) WithURL(u string) *ErrorInfo {
	if e != nil {
		e.URL = u
	}
	return e
}

// --- Rendering Logic ---

// WriteErrorText prints a formatted, human-readable block describing the error.
func WriteErrorText(w io.Writer, info *ErrorInfo) error {
	if info == nil {
		return nil
	}

	title := info.Title
	if title == "" {
		title = "Execution failed"
	}

	header := SeverityLabel("error", fmt.Sprintf("%s (%s)", title, info.Code), w)

	var sb strings.Builder
	sb.WriteString(header)
	sb.WriteByte('\n')

	if info.Message != "" {
		sb.WriteString("  Message: ")
		sb.WriteString(info.Message)
		sb.WriteByte('\n')
	}
	if info.Action != "" {
		sb.WriteString("  Fix:     ")
		sb.WriteString(info.Action)
		sb.WriteByte('\n')
	}
	if info.URL != "" {
		sb.WriteString("  Help:    ")
		sb.WriteString(info.URL)
		sb.WriteByte('\n')
	}

	if len(info.Evidence) > 0 {
		sb.WriteString("  Evidence:\n")
		// Iterate in sorted key order so identical evidence sets
		// render in identical order across runs. Map iteration is
		// randomised in Go, so the previous shape produced
		// flapping diagnostic output that broke goldens and made
		// support transcripts hard to compare.
		keys := slices.Sorted(maps.Keys(info.Evidence))
		for _, k := range keys {
			sb.WriteString("    - ")
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(info.Evidence[k])
			sb.WriteByte('\n')
		}
	}

	_, err := io.WriteString(w, sb.String())
	if err != nil {
		return fmt.Errorf("write error text: %w", err)
	}
	return nil
}

// IsSentinel returns true if the error matches a defined platform sentinel.
func IsSentinel(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrViolationsFound) ||
		errors.Is(err, ErrDiagnosticsFound) ||
		errors.Is(err, ErrIndeterminateOnly) ||
		errors.Is(err, ErrValidationWarnings) ||
		errors.Is(err, ErrValidationFailed) ||
		errors.Is(err, ErrSecurityAuditFindings) ||
		errors.Is(err, ErrInterrupted) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrInternal) ||
		// Public facade sentinels classified by ExitCode into
		// ExitInputError(2)/ExitViolations(3) are platform sentinels
		// too. Without these, the executor prints a contradictory
		// INTERNAL_ERROR banner over output the command already wrote.
		errors.Is(err, appcontracts.ErrInvalidInput) ||
		errors.Is(err, appcontracts.ErrFailingTests)
}

// IsReportableInputError reports whether err is a facade input error
// (wrapping ErrInvalidInput, classified as exit 2) whose message has NOT
// been shown to the user yet.
//
// IsSentinel deliberately includes ErrInvalidInput so the error is never
// presented as an INTERNAL_ERROR. But unlike the finding/validation
// sentinels — returned only after the command printed its own output —
// an ErrInvalidInput error ("--format must be json: invalid input")
// carries the only copy of its message. The executor must therefore
// still print it, or the command exits 2 in silence.
//
// The validation sentinels are excluded: commands that return them have
// already printed their diagnostic listing.
func IsReportableInputError(err error) bool {
	return errors.Is(err, appcontracts.ErrInvalidInput) &&
		ExitCode(err) == ExitInputError &&
		!errors.Is(err, ErrValidationFailed) &&
		!errors.Is(err, ErrValidationWarnings)
}

// FixFor returns the user's fix and its reason when err carries them.
func FixFor(err error) (fix, reason string, ok bool) {
	fe, ok := errors.AsType[*appcontracts.FixableError](err)
	if !ok {
		return "", "", false
	}
	return fe.Fix, fe.Reason, true
}
