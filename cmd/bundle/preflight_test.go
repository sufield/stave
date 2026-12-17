package bundle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/cli/ui"
)

// These exercise the pre-assessment checks (PreRunE flag validation and
// input-dir/argv construction), so no self-assessment subprocess runs.

func prepare(t *testing.T, args ...string) (*options, error) {
	t.Helper()
	cmd := NewCmd()
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	opts := &options{}
	opts.IncludeASFF, _ = cmd.Flags().GetBool("include-asff")
	opts.ASFFAccountID, _ = cmd.Flags().GetString(asffAccountFlag)
	opts.ASFFRegion, _ = cmd.Flags().GetString(asffRegionFlag)
	return opts, opts.prepareASFF(cmd)
}

func TestBundleASFFFlags_RequireIncludeASFF(t *testing.T) {
	_, err := prepare(t, "--asff-account", "111122223333")
	var ue *ui.UserError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "--asff-account requires --include-asff") {
		t.Fatalf("err = %v, want UserError about --include-asff", err)
	}
}

func TestBundleASFFFlags_InvalidRegion(t *testing.T) {
	t.Setenv("AWS_ACCOUNT_ID", "")
	t.Setenv("AWS_REGION", "")
	_, err := prepare(t, "--include-asff", "--asff-region", "east")
	var ue *ui.UserError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "--asff-region") {
		t.Fatalf("err = %v, want UserError naming --asff-region", err)
	}
}

func TestBundleASFFFlags_EnvFallback(t *testing.T) {
	t.Setenv("AWS_ACCOUNT_ID", "999988887777")
	t.Setenv("AWS_REGION", "eu-west-1")
	opts, err := prepare(t, "--include-asff", "--asff-region", "us-east-1")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if opts.ASFFAccountID != "999988887777" || opts.ASFFRegion != "us-east-1" {
		t.Errorf("got (%q, %q), want account from env and region from flag", opts.ASFFAccountID, opts.ASFFRegion)
	}
}

func TestBundleASFFFlags_NotRequestedIsNoop(t *testing.T) {
	t.Setenv("AWS_REGION", "not-a-region")
	if _, err := prepare(t); err != nil {
		t.Fatalf("without --include-asff, env must be ignored: %v", err)
	}
}

func TestAssessmentArgs_ControlsOnlyWhenSet(t *testing.T) {
	evalTime := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	base := options{ObservationsDir: "obs", MaxUnsafe: "168h"}

	embedded := strings.Join(assessmentArgs(&base, evalTime), " ")
	if strings.Contains(embedded, "--controls") {
		t.Errorf("no -i must omit --controls so apply uses the embedded catalog: %s", embedded)
	}

	withDir := base
	withDir.ControlsDir = "ctl"
	if got := strings.Join(assessmentArgs(&withDir, evalTime), " "); !strings.Contains(got, "--controls ctl") {
		t.Errorf("-i ctl must pass --controls ctl: %s", got)
	}
}

func TestCheckInputDirs(t *testing.T) {
	obs := t.TempDir()
	if err := checkInputDirs(&options{ObservationsDir: obs}); err != nil {
		t.Errorf("empty controls dir (embedded catalog) must be accepted: %v", err)
	}
	for name, opts := range map[string]*options{
		"missing controls":     {ControlsDir: "/nonexistent-ctl", ObservationsDir: obs},
		"missing observations": {ObservationsDir: "/nonexistent-obs"},
	} {
		var ue *ui.UserError
		if err := checkInputDirs(opts); !errors.As(err, &ue) {
			t.Errorf("%s: err = %v, want ui.UserError (exit 2)", name, err)
		}
	}
}

func TestAssessmentComplete(t *testing.T) {
	for code, want := range map[int]bool{0: true, 3: true, 5: true, 2: false, 4: false, 6: false, 130: false} {
		if got := assessmentComplete(code); got != want {
			t.Errorf("assessmentComplete(%d) = %v, want %v", code, got, want)
		}
	}
}
