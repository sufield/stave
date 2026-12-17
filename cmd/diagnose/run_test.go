package diagnose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation/diagnosis"
	"github.com/sufield/stave/internal/core/kernel"
	clockadp "github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/platform/fsutil"
)

type diagnoseObsRepoStub struct {
	snapshots []asset.Snapshot
}

func (s diagnoseObsRepoStub) LoadSnapshots(_ context.Context, _ string) (appcontracts.LoadResult, error) {
	return appcontracts.LoadResult{Snapshots: s.snapshots}, nil
}

type diagnoseInvRepoStub struct {
	controls []policy.ControlDefinition
}

func (s diagnoseInvRepoStub) LoadControls(context.Context, string) ([]policy.ControlDefinition, error) {
	return s.controls, nil
}

func TestDiagnosePathNormalization(t *testing.T) {
	ctlDir := filepath.Join(t.TempDir(), "ctl")
	obsDir := filepath.Join(t.TempDir(), "obs")
	if err := os.MkdirAll(ctlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(obsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cleaned := fsutil.CleanUserPath(ctlDir + string(os.PathSeparator) + ".")
	if cleaned != ctlDir {
		t.Fatalf("CleanUserPath = %q, want %q", cleaned, ctlDir)
	}

	if err := dircheck.CheckDir(ctlDir); err != nil {
		t.Fatalf("CheckDir(%q) error = %v", ctlDir, err)
	}
}

func TestDiagnosePathNormalization_DirErrors(t *testing.T) {
	tmp := t.TempDir()
	notDir := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := dircheck.CheckDir(notDir); !errors.Is(err, ui.ErrNotDirectory) {
		t.Fatalf("expected directory error, got %v", err)
	}
}

func TestDiagnoseParseHelpers(t *testing.T) {
	maxDur, err := cliflags.ParseDurationFlag("7d", "--max-unsafe")
	if err != nil || maxDur != 7*24*time.Hour {
		t.Fatalf("ParseDurationFlag() = (%s, %v), want (168h, nil)", maxDur, err)
	}
	if _, parseErr := cliflags.ParseDurationFlag("bad", "--max-unsafe"); parseErr == nil {
		t.Fatal("expected max-unsafe parse error")
	}

	clock, err := compose.ResolveClock("")
	if err != nil {
		t.Fatalf("ResolveClock() default error = %v", err)
	}
	if _, ok := clock.(clockadp.RealClock); !ok {
		t.Fatalf("default clock type = %T, want clockadp.RealClock", clock)
	}

	clock, err = compose.ResolveClock("2026-01-15T00:00:00Z")
	if err != nil {
		t.Fatalf("ResolveClock() fixed error = %v", err)
	}
	fixed, ok := clock.(clockadp.FixedClock)
	if !ok || !time.Time(fixed).Equal(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("fixed clock = %#v", clock)
	}

	if _, err := compose.ResolveClock("bad"); err == nil {
		t.Fatal("expected now parse error")
	}
}

func TestRunnerBuildAppConfig(t *testing.T) {
	f := compose.DefaultFactories()
	obsRepo, _ := f.NewObsRepo()
	ctlRepo, _ := f.NewCtlRepo()
	runner := NewRunner(obsRepo, ctlRepo, clockadp.RealClock{})

	fakeStdin := strings.NewReader(`{"findings":[]}`)
	cfg := Config{
		ControlsDir:     "ctl",
		ObservationsDir: "obs",
		PreviousOutput:  "-",
		Stdin:           fakeStdin,
	}
	appCfg, err := runner.buildAuditRequest(cfg, 24*time.Hour)
	if err != nil {
		t.Fatalf("buildAuditRequest(stdin) error = %v", err)
	}
	if appCfg.BaselineReport == nil {
		t.Fatal("expected BaselineReport to be set from stdin")
	}

	cfg = Config{
		ControlsDir:     "ctl",
		ObservationsDir: "obs",
	}
	appCfg, err = runner.buildAuditRequest(cfg, 24*time.Hour)
	if err != nil {
		t.Fatalf("buildAuditRequest(no previous) error = %v", err)
	}
	if appCfg.BaselineReport != nil {
		t.Fatalf("expected BaselineReport nil, got %#v", appCfg.BaselineReport)
	}

	var buf bytes.Buffer
	if compose.ResolveStdout(&buf, true, "text") != io.Discard {
		t.Fatal("ResolveStdout(quiet=true, text) should return io.Discard")
	}
	if compose.ResolveStdout(&buf, true, "json") == io.Discard {
		t.Fatal("ResolveStdout(quiet=true, json) should preserve stdout for piping")
	}
}

func TestPresenterRenderReport_BareJSON(t *testing.T) {
	report := &diagnosis.Report{
		Issues: []diagnosis.Insight{
			{Case: diagnosis.ScenarioEmptyFindings, Signal: "s", Evidence: "e", Action: "a"},
		},
		Summary: diagnosis.Summary{
			TotalSnapshots:     1,
			TotalAssets:        1,
			TotalControls:      1,
			TimeSpan:           kernel.Duration(time.Hour),
			MinCapturedAt:      time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			MaxCapturedAt:      time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC),
			EvaluationTime:     time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC),
			MaxUnsafeThreshold: kernel.Duration(time.Hour),
			ViolationsFound:    1,
			AttackSurface:      1,
		},
	}

	var buf bytes.Buffer
	p := &Presenter{W: &buf, Format: appcontracts.FormatJSON}
	if err := p.RenderReport(report); err != nil {
		t.Fatalf("RenderReport() error = %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal diagnose json: %v", err)
	}
	// Bare JSON should NOT have an envelope "ok" field
	if _, ok := out["ok"]; ok {
		t.Fatalf("did not expect envelope in bare JSON mode: %s", buf.String())
	}
	if _, ok := out["schema_version"]; !ok {
		t.Fatalf("expected schema_version in bare JSON output, got %s", buf.String())
	}
}

// Factory error testing moved to RunE integration tests — the runner
// no longer owns factory lifecycle.

func TestPresenterRenderReport_Branches(t *testing.T) {
	report := &diagnosis.Report{
		Issues: []diagnosis.Insight{},
		Summary: diagnosis.Summary{
			TotalSnapshots:     1,
			TotalAssets:        1,
			TotalControls:      1,
			TimeSpan:           kernel.Duration(time.Hour),
			MinCapturedAt:      time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			MaxCapturedAt:      time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC),
			EvaluationTime:     time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC),
			MaxUnsafeThreshold: kernel.Duration(time.Hour),
		},
	}

	var out bytes.Buffer
	p := &Presenter{W: &out, Format: appcontracts.FormatText}
	if err := p.RenderReport(report); err != nil {
		t.Fatalf("text report error = %v", err)
	}
	if !strings.Contains(out.String(), "Summary") {
		t.Fatalf("expected text summary output, got %s", out.String())
	}

	out.Reset()
	p.Format = appcontracts.FormatJSON
	if err := p.RenderReport(report); err != nil {
		t.Fatalf("json report error = %v", err)
	}
	if !strings.Contains(out.String(), "\"schema_version\"") {
		t.Fatalf("expected json output, got %s", out.String())
	}
}
