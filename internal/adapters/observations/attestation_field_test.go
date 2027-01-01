package observations

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// Stave no longer reads the "attestation" field. The error must say to remove
// it, for a snapshot file and for a bundle entry.
func TestAttestationFieldSaysRemoveIt(t *testing.T) {
	const snap = `{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[],"attestation":{}}`
	for name, body := range map[string]string{
		"file":   snap,
		"bundle": `{"schema_version":"obs.v0.1","snapshots":[` + snap + `]}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := NewObservationLoader().LoadSnapshots(t.Context(), dir)
			var fe *appcontracts.FixableError
			if !errors.As(err, &fe) || !strings.Contains(fe.Fix, `Remove the "attestation" field`) {
				t.Fatalf("err = %v, want a fix that says to remove the attestation field", err)
			}
		})
	}
}
