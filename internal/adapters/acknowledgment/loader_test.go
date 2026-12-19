package acknowledgment

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

func writeAcks(t *testing.T, expiry string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "acks.yaml")
	body := "acknowledgments:\n  - control_id: CTL.T.001\n    asset_id: b1\n    rationale: x\n    acknowledged_by: me\n    acknowledged_date: \"2025-01-01\"\n    expiry_date: \"" + expiry + "\"\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A typo in expiry_date must be rejected, not silently treated as a
// permanent acknowledgment.
func TestLoad_RejectsUnparseableExpiryDate(t *testing.T) {
	for _, bad := range []string{"01/02/2025", "2025-13-01", "tomorrow"} {
		_, err := Load(writeAcks(t, bad))
		if err == nil {
			t.Errorf("Load(expiry_date=%q) = nil error, want rejection", bad)
			continue
		}
		var fe *appcontracts.FixableError
		if !errors.As(err, &fe) {
			t.Errorf("Load(expiry_date=%q) error %v is not a FixableError (exit 2)", bad, err)
		}
		if !strings.Contains(err.Error(), bad) {
			t.Errorf("error %q does not name the bad value %q", err, bad)
		}
	}
}

func TestLoad_AcceptsValidExpiryDate(t *testing.T) {
	cfg, err := Load(writeAcks(t, "2026-12-31"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg == nil || cfg.FindRule("CTL.T.001", "b1") == nil {
		t.Fatal("expected the rule to load")
	}
}
