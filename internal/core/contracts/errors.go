package contracts

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"

	"github.com/sufield/stave/internal/core/kernel"
)

// ErrViolationsFound signals that the operation completed but violations were detected.
var ErrViolationsFound = errors.New("violations found")

// ErrValidationFailed signals that validation produced one or more
// errors, OR (under strict mode) one or more warnings. The
// validation package's Report.ExitError method returns this to
// caller-side gating code; cli/ui re-exports it as
// ui.ErrValidationFailed so existing exit-code mapping continues to
// work via errors.Is.
var ErrValidationFailed = errors.New("validation failed")

// ErrValidationWarnings signals that validation produced warnings
// only (no errors) and the caller is in non-strict mode. Sibling of
// ErrValidationFailed; same re-export pattern in cli/ui.
var ErrValidationWarnings = errors.New("validation warnings")

// ErrNoControls marks a control source that gives no controls.
var ErrNoControls = errors.New("no controls found")

// ErrInvalidInput marks user-input errors (bad flags, missing args,
// unsupported formats). CLI maps errors.Is matches to exit code 2.
var ErrInvalidInput = errors.New("invalid input")

// ErrFailingTests signals that control tests completed but at least
// one test case did not match its expected verdict. CLI maps to exit 3.
var ErrFailingTests = errors.New("control tests failed")

// FixableError is an input problem the user can resolve. Fix says what to
// do; Reason says why Stave needs it. It counts as invalid input (exit 2),
// and the CLI prints Fix and Reason instead of a generic hint.
type FixableError struct {
	Err    error
	Fix    string
	Reason string
	// Sanitized returns Err's message with the names in it masked, for
	// --sanitize. Nil when the message holds no names.
	Sanitized func(kernel.Sanitizer) string
}

// NewFixableError wraps err with the user's fix and the reason for it.
func NewFixableError(err error, fix, reason string) *FixableError {
	return &FixableError{Err: err, Fix: fix, Reason: reason}
}

// NewFileError is the error for a file or folder that the user named and that
// Stave can't use. doing names the action and the kind of file, such as "read
// baseline file". The message has the path once.
func NewFileError(doing, path string, err error) error {
	if fixable, ok := errors.AsType[*FixableError](err); ok {
		return fixable // says it better
	}
	fix := "Correct the file, or give another one."
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		err, fix = pathErr.Err, "Check the path and its permissions."
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fix = "Check the path: there is no such file or folder."
	case errors.Is(err, syscall.EISDIR):
		fix = "Give the path of a file, not of a folder."
	case errors.Is(err, syscall.ENOTDIR):
		fix = "Give the path of a folder, not of a file."
	}
	return &FixableError{Err: fmt.Errorf("%s %s: %w", doing, path, err), Fix: fix}
}

func (e *FixableError) Error() string { return e.Err.Error() }

// Unwrap exposes the cause and ErrInvalidInput, so errors.Is matches both.
func (e *FixableError) Unwrap() []error { return []error{e.Err, ErrInvalidInput} }

// SanitizedMessage returns err's message with the names a FixableError in it
// knows about masked.
func SanitizedMessage(err error, s kernel.Sanitizer) string {
	msg := err.Error()
	if fe, ok := errors.AsType[*FixableError](err); ok && fe.Sanitized != nil {
		msg = strings.Replace(msg, fe.Error(), fe.Sanitized(s), 1)
	}
	return msg
}
