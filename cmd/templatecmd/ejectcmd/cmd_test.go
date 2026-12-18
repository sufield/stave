package ejectcmd

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// A second eject into the same directory must fail and leave the first
// copy, with any edits, untouched.
func TestRunEject_RefusesExistingDirectory(t *testing.T) {
	out := filepath.Join(t.TempDir(), "copy")
	if err := runEject(io.Discard, "critical-findings", &options{Output: out}); err != nil {
		t.Fatalf("first eject: %v", err)
	}
	manifest := filepath.Join(out, "template.yaml")
	if err := os.WriteFile(manifest, []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runEject(io.Discard, "critical-findings", &options{Output: out})
	if !errors.Is(err, stave.ErrInvalidInput) {
		t.Fatalf("second eject: want an invalid-input error, got %v", err)
	}
	if got, _ := os.ReadFile(manifest); string(got) != "edited\n" {
		t.Fatalf("second eject changed the edited file: %q", got)
	}
}
