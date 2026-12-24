package dircheck

import (
	"fmt"
	"os"

	"github.com/sufield/stave/internal/cli/ui"
)

// CheckDir verifies that the given path exists and is a directory.
// It returns a standard error without CLI-specific formatting, making it
// suitable for use in internal packages.
func CheckDir(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat directory %s: %w", path, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s: %w", path, ui.ErrNotDirectory)
	}
	return nil
}

// ValidateFlagDir is a CLI helper that validates a directory path associated
// with a flag. If validation fails, it enriches the error with UI-specific
// hints.
func ValidateFlagDir(flag, path string, hint error) error {
	if err := CheckDir(path); err != nil {
		return ui.DirectoryAccessError(flag, path, err, hint) //nolint:wrapcheck // already names the flag and path, and carries the fix (exit 2).
	}
	return nil
}
