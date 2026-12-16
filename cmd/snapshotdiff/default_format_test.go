package snapshotdiff

import "testing"

func TestDefaultFormatIsAccepted(t *testing.T) {
	cmd := NewCmd()
	if got := cmd.Flags().Lookup("format").DefValue; got != "table" {
		t.Fatalf("default --format = %q, want table (the only text form compare renders)", got)
	}
}
