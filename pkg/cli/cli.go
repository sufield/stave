// Package cli is the public CLI-support API for the persona tools built
// on Stave (stave-grc, stave-author, stave-collect, stave-reason). It
// gives them the same exit codes, error types, error rendering, safe file
// I/O and help conventions as the `stave` binary, so each tool behaves
// like Stave without importing Stave's internal packages.
//
// It deliberately has no cobra dependency: flag parsing stays in each
// tool. Everything here is plain functions and values.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/platform/metadata"
	"github.com/sufield/stave/internal/util/jsonutil"
)

// Exit codes, identical to the `stave` binary's.
const (
	ExitSuccess           = ui.ExitSuccess
	ExitSecurity          = ui.ExitSecurity
	ExitInputError        = ui.ExitInputError
	ExitViolations        = ui.ExitViolations
	ExitInternal          = ui.ExitInternal
	ExitIndeterminate     = ui.ExitIndeterminate
	ExitAttestationFailed = ui.ExitAttestationFailed
	ExitInterrupted       = ui.ExitInterrupted
)

// Sentinel errors. Returning one makes ExitCode pick the matching exit
// code; ReportError prints nothing for them because the command has
// already printed its result.
var (
	ErrViolationsFound       = ui.ErrViolationsFound       // Used by: stave-author, stave-collect, stave-grc.
	ErrDiagnosticsFound      = ui.ErrDiagnosticsFound      // Used by: stave-collect.
	ErrSecurityAuditFindings = ui.ErrSecurityAuditFindings // Used by: stave-grc, stave-reason.
	ErrIndeterminateOnly     = ui.ErrIndeterminateOnly     // Used by: stave-grc.
)

// UserError marks a user-input problem: exit 2.
// Used by: stave-author, stave-collect, stave-grc, stave-reason.
type UserError = ui.UserError

// WriteOptions controls SafeWriteFile.
// Used by: stave-grc.
type WriteOptions = fsutil.WriteOptions

// OfflineHelpSuffix is appended to a command's long help.
// Used by: stave-author, stave-collect, stave-grc, stave-reason.
const OfflineHelpSuffix = metadata.OfflineHelpSuffix

// ExitCode maps an error to the process exit code.
func ExitCode(err error) int { return ui.ExitCode(err) }

// ReportError writes err to w (an error line, plus the fix and reason
// when the error carries them) and returns the exit code. Sentinel
// errors print nothing. Call it from main with the error from Execute.
func ReportError(w io.Writer, err error) int {
	if err == nil {
		return ExitSuccess
	}
	code := ExitCode(err)
	if ui.IsSentinel(err) && !ui.IsReportableInputError(err) {
		return code
	}
	fmt.Fprintf(w, "Error: %v\n", err)
	if fix, reason, ok := ui.FixFor(err); ok {
		fmt.Fprintf(w, "  Fix: %s\n", fix)
		if reason != "" {
			fmt.Fprintf(w, "  Why: %s\n", reason)
		}
	}
	return code
}

// Main runs a tool's root command and exits the process with the right
// code. run receives a context cancelled on Ctrl-C.
// Used by: stave-author, stave-collect, stave-grc, stave-reason.
func Main(run func(ctx context.Context) error) {
	ctx, cancel := signalContext()
	err := run(ctx)
	cancel()
	if errors.Is(err, context.Canceled) {
		os.Exit(ExitInterrupted)
	}
	os.Exit(ReportError(os.Stderr, err))
}

// NewPager pages output to a terminal; see the stave binary's --no-pager.
// Used by: stave-author, stave-collect, stave-grc.
func NewPager(ctx context.Context, w io.Writer, enabled bool) (io.Writer, func() error) {
	return ui.NewPager(ctx, w, enabled)
}

// ReadFileLimited reads a file, refusing files over Stave's size limit.
// Used by: stave-author, stave-collect, stave-grc, stave-reason.
func ReadFileLimited(path string) ([]byte, error) {
	return fsutil.ReadFileLimited(path) //nolint:wrapcheck // returns *PathError or the size-limit error unchanged
}

// ReadFileOrStdin reads file, or stdin when file is empty.
// Used by: stave-reason.
func ReadFileOrStdin(file string, stdin io.Reader) ([]byte, error) {
	return fsutil.ReadFileOrStdin(file, stdin) //nolint:wrapcheck // returns the read error unchanged
}

// LimitedReadAll reads r up to Stave's size limit.
// Used by: stave-author, stave-grc.
func LimitedReadAll(r io.Reader, sourceName string) ([]byte, error) {
	return fsutil.LimitedReadAll(r, sourceName) //nolint:wrapcheck // returns the read error unchanged
}

// CleanUserPath cleans a user-supplied path ("" and "-" pass through).
// Used by: stave-author, stave-grc, stave-reason.
func CleanUserPath(p string) string { return fsutil.CleanUserPath(p) }

// SafeWriteFile writes data refusing overwrites and symlinks unless opts
// allows them (--force, --allow-symlink-output).
// Used by: stave-author, stave-grc.
func SafeWriteFile(path string, data []byte, opts WriteOptions) error {
	return fsutil.SafeWriteFile(path, data, opts) //nolint:wrapcheck // the error names the path and the refused condition
}

// ConfigWriteOpts are the write options for a generated config file
// (0644, overwrite allowed, symlinks refused).
// Used by: stave-author, stave-grc.
func ConfigWriteOpts() WriteOptions { return fsutil.ConfigWriteOpts() }

// WriteTo calls fn with stdout, or with a new file at path when path is
// set (created with ConfigWriteOpts). A close error is returned.
// Used by: stave-grc.
func WriteTo(stdout io.Writer, path string, fn func(io.Writer) error) (err error) {
	if path == "" {
		return fn(stdout)
	}
	f, openErr := fsutil.SafeCreateFile(path, fsutil.ConfigWriteOpts())
	if openErr != nil {
		return fmt.Errorf("create output file %q: %w", path, openErr)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("close output file %q: %w", path, closeErr)
		}
	}()
	return fn(f)
}

// maxWarnings is how many warnings WriteWarnings prints before a count.
const maxWarnings = 2

// WriteWarnings prints up to two warnings and a count of the rest.
// Used by: stave-grc, stave-reason.
func WriteWarnings(w io.Writer, warnings []string) {
	for i, warn := range warnings {
		if i >= maxWarnings {
			fmt.Fprintf(w, "... %d more warnings (use --verbose to see all)\n", len(warnings)-maxWarnings)
			return
		}
		fmt.Fprintln(w, warn)
	}
}

// CheckFlagDir verifies that path, given for flag (e.g. "--controls"),
// is an existing directory. The error names the flag and carries the
// same fix as the stave binary's (exit 2).
// Used by: stave-author.
func CheckFlagDir(flag, path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return ui.DirectoryAccessError(flag, path, err, nil) //nolint:wrapcheck // names the flag and path and carries the fix
	}
	if !fi.IsDir() {
		return ui.DirectoryAccessError(flag, path, ui.ErrNotDirectory, nil) //nolint:wrapcheck // names the flag and path and carries the fix
	}
	return nil
}

// WriteJSON writes v as indented JSON without HTML escaping, the way the
// stave binary writes its JSON output.
// Used by: stave-author.
func WriteJSON(w io.Writer, v any) error {
	return jsonutil.WriteIndented(w, v) //nolint:wrapcheck // stream write; the caller names the output
}
