package stave

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFileLimited(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("dsl_version: ctrl.v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFileLimited(p)
	if err != nil || string(got) != "dsl_version: ctrl.v1\n" {
		t.Fatalf("ReadFileLimited = %q, %v", got, err)
	}
	if ControlSchemaVersion != "ctrl.v1" {
		t.Fatalf("ControlSchemaVersion = %q, want ctrl.v1", ControlSchemaVersion)
	}
}
