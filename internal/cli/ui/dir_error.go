package ui

import (
	"errors"
	"fmt"
	"os"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// ErrNotDirectory marks a path that exists but is not a directory.
var ErrNotDirectory = errors.New("not a directory")

// DirectoryAccessError returns a structured, user-friendly error explaining why
// a directory is inaccessible. It associates the error with a remediation hint.
func DirectoryAccessError(flagName, path string, err error, hint error) error {
	if err == nil {
		return nil
	}

	var msg error
	switch {
	case errors.Is(err, os.ErrNotExist):
		msg = appcontracts.NewFixableError(
			fmt.Errorf("%s path %q does not exist", flagName, path),
			fmt.Sprintf("Pass %s the path of an existing directory, or create %q first.", flagName, path),
			fmt.Sprintf("Stave reads the files for %s from that directory and cannot run without it.", flagName))
	case errors.Is(err, os.ErrPermission):
		msg = appcontracts.NewFixableError(
			fmt.Errorf("%s path %q permission denied", flagName, path),
			fmt.Sprintf("Give your user read and execute permission on %q (for example `chmod u+rx %s`).", path, path),
			fmt.Sprintf("Stave must list and read the directory to load the files for %s.", flagName))
	case errors.Is(err, ErrNotDirectory):
		msg = appcontracts.NewFixableError(
			fmt.Errorf("%s path %q is a file, not a directory", flagName, path),
			fmt.Sprintf("Pass %s the directory that contains the file, not the file itself.", flagName),
			fmt.Sprintf("Stave loads every file in the %s directory, so it needs the directory path.", flagName))
	default:
		// Wrap the original error to preserve the underlying cause for debugging.
		msg = fmt.Errorf("%s path %q is not accessible: %w",
			flagName, path, err)
	}

	// WithHint attaches remediation sentinels to the error chain.
	return WithHint(msg, hint)
}
