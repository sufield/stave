package eval

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// An explicit --graph-findings path that can't be read used to yield
// "no graph findings" with only a log line, dropping chain findings.
func TestIngestGraphFindings_Errors(t *testing.T) {
	dir := t.TempDir()

	if _, err := ingestGraphFindings(filepath.Join(dir, "missing")); !errors.Is(err, appcontracts.ErrInvalidInput) {
		t.Errorf("missing dir: got %v, want ErrInvalidInput", err)
	}

	file := filepath.Join(dir, "file.csv")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ingestGraphFindings(file); !errors.Is(err, appcontracts.ErrInvalidInput) {
		t.Errorf("file instead of dir: got %v, want ErrInvalidInput", err)
	}

	// A relation path that exists but can't be read (a directory here)
	// must fail the run instead of being skipped.
	if err := os.Mkdir(filepath.Join(dir, "bucket_hijack_path.csv"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ingestGraphFindings(dir); err == nil {
		t.Error("unreadable relation file: got nil error")
	}

	// Relations with no .csv file are normal.
	if got, err := ingestGraphFindings(t.TempDir()); err != nil || len(got) != 0 {
		t.Errorf("empty dir: got %d findings, err %v", len(got), err)
	}
}
