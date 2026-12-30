package observations

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	contractvalidator "github.com/sufield/stave/internal/contracts/validator"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFile_WrongShapeNamesTheFix(t *testing.T) {
	_, err := LoadFile(writeTemp(t, `{"hello":1}`))
	fe, ok := errors.AsType[*appcontracts.FixableError](err)
	if !ok || fe.Fix == "" || fe.Reason == "" {
		t.Fatalf("want a FixableError with fix and reason, got %v", err)
	}
}

func TestLoadFile_SnapshotShapeKeepsSchemaError(t *testing.T) {
	// Right shape, bad content: the specific schema error, not the shape fix.
	_, err := LoadFile(writeTemp(t, `{"assets":[]}`))
	if err == nil {
		t.Fatal("want a schema error")
	}
	if !errors.Is(err, contractvalidator.ErrSchemaValidationFailed) {
		t.Fatalf("a snapshot-shaped file must keep its schema error, got %v", err)
	}
	if fe, ok := errors.AsType[*appcontracts.FixableError](err); ok && strings.Contains(fe.Fix, "top-level") {
		t.Fatalf("a snapshot-shaped file must not get the shape fix, got %q", fe.Fix)
	}
}
