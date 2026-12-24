package acknowledgment

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	acc, err := Load(writeAcks(t, "2026-12-31"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if acc.Acknowledgments == nil || acc.Acknowledgments.FindRule("CTL.T.001", "b1") == nil {
		t.Fatal("expected the rule to load")
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "stave-acknowledgments.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The file `stave exempt` writes carries all three kinds; each must load.
func TestLoad_AllThreeKinds(t *testing.T) {
	acc, err := Load(writeFile(t, `acknowledgments:
  - control_id: CTL.T.001
    asset_id: b1
    rationale: x
    acknowledged_by: me
    acknowledged_date: "2025-01-01"
    status: active
  - control_id: CTL.T.002
    asset_id: b1
    rationale: revoked by stave exempt remove
    acknowledged_by: me
    acknowledged_date: "2025-01-01"
    status: revoked
exceptions:
  - control_id: CTL.T.003
    asset_id: b2
    expiry_date: "2099-01-01"
    reason: migration
exemptions:
  - asset_pattern: "test-*"
    reason: test fixtures
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if acc.Acknowledgments.FindRule("CTL.T.001", "b1") == nil {
		t.Error("active acknowledgment not loaded")
	}
	if acc.Acknowledgments.FindRule("CTL.T.002", "b1") != nil {
		t.Error("revoked acknowledgment must not apply")
	}
	if acc.Exceptions.ShouldExcept("CTL.T.003", "b2", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) == nil {
		t.Error("exception not loaded")
	}
	if acc.Exemptions.ShouldExempt("test-bucket") == nil {
		t.Error("exemption not loaded")
	}
}

func TestLoad_RejectsBadExceptionExpiry(t *testing.T) {
	_, err := Load(writeFile(t, "exceptions:\n  - control_id: CTL.T.003\n    asset_id: b2\n    expiry_date: soon\n"))
	var fe *appcontracts.FixableError
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v, want FixableError", err)
	}
}
