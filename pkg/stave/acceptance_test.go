package stave_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

const acceptedBucket = "res:aws:s3:bucket:example-public-bucket"

// The file that `stave exempt` writes works in a Go program as it does with
// --acknowledgment-file, and the result says which findings were accepted.
func TestLoadAcceptance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stave-acknowledgments.yaml")
	if err := os.WriteFile(path, []byte(`acknowledgments:
  - control_id: CTL.S3.PUBLIC.001
    asset_id: `+acceptedBucket+`
    rationale: Public website assets, reviewed
    acknowledged_by: security-lead
    acknowledged_date: "2026-01-10"
    expiry_date: "2027-06-30"
    status: active
exceptions:
  - control_id: CTL.S3.CONTROLS.001
    asset_id: `+acceptedBucket+`
    expiry_date: "2027-06-30"
    reason: migration
`), 0o600); err != nil {
		t.Fatal(err)
	}
	acc, err := stave.LoadAcceptance(path)
	if err != nil {
		t.Fatal(err)
	}
	config := func(now time.Time) stave.Config {
		return stave.Config{
			SnapshotsDir:        "../../examples/public-bucket/observations",
			EvalTime:            now,
			AcknowledgmentRules: acc.Acknowledgments,
			ExceptionRules:      acc.Exceptions,
			ExemptionRules:      acc.Exemptions,
		}
	}
	check := func(t *testing.T, a *stave.Assessment, accepted bool) {
		t.Helper()
		suppressed := 0
		for _, f := range a.Findings {
			if f.IsSuppressed() {
				suppressed++
			}
		}
		want := 0
		if accepted {
			want = 2
		}
		if len(a.Findings) != 2 || suppressed != want {
			t.Errorf("%d of %d findings are suppressed, want %d of 2", suppressed, len(a.Findings), want)
		}
		fs := a.FindingsForControl("CTL.S3.PUBLIC.001")
		if len(fs) != 1 || fs[0].Suppression == nil {
			t.Fatalf("the acknowledged finding must stay in the result with its record, got %+v", fs)
		}
		s := fs[0].Suppression
		if fs[0].IsSuppressed() != accepted || s.Kind != "acknowledgment" || s.AcknowledgedBy != "security-lead" ||
			s.Rationale != "Public website assets, reviewed" || s.ExpiryDate != "2027-06-30" {
			t.Errorf("suppressed %v, record %+v; want suppressed %v and the record of the file", fs[0].IsSuppressed(), s, accepted)
		}
	}

	now := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	a, err := stave.Apply(context.Background(), config(now))
	if err != nil {
		t.Fatal(err)
	}
	check(t, a, true)

	t.Run("read back from saved JSON", func(t *testing.T) {
		raw, err := stave.ApplyJSON(context.Background(), config(now))
		if err != nil {
			t.Fatal(err)
		}
		saved := filepath.Join(t.TempDir(), "evaluation.json")
		if err := os.WriteFile(saved, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := stave.LoadAssessment(context.Background(), saved)
		if err != nil {
			t.Fatal(err)
		}
		check(t, a, true)
	})

	t.Run("expired", func(t *testing.T) {
		a, err := stave.Apply(context.Background(), config(time.Date(2027, 7, 2, 0, 0, 0, 0, time.UTC)))
		if err != nil {
			t.Fatal(err)
		}
		check(t, a, false)
	})
}

func TestLoadAcceptanceErrors(t *testing.T) {
	if _, err := stave.LoadAcceptance(filepath.Join(t.TempDir(), "none.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v, want os.ErrNotExist", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("acknowledgments:\n  - control_id: CTL.T.001\n    asset_id: a\n    expiry_date: tomorrow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var fixable *stave.FixableError
	if _, err := stave.LoadAcceptance(bad); !errors.As(err, &fixable) {
		t.Errorf("bad expiry date: %v, want a FixableError", err)
	}
}
