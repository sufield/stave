package ui

import (
	"fmt"
	"os"
	"testing"
)

func TestDirectoryAccessError_IsFixableInput(t *testing.T) {
	for _, cause := range []error{os.ErrNotExist, os.ErrPermission, ErrNotDirectory} {
		err := DirectoryAccessError("--observations", "obs", fmt.Errorf("stat obs: %w", cause), nil)
		if ExitCode(err) != ExitInputError {
			t.Errorf("%v: exit = %d, want %d", cause, ExitCode(err), ExitInputError)
		}
		if fix, reason, ok := FixFor(err); !ok || fix == "" || reason == "" {
			t.Errorf("%v: fix = %q, reason = %q", cause, fix, reason)
		}
	}
}
