package apply

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	appeval "github.com/sufield/stave/internal/app/eval"
	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/internal/cli/ui"
	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
)

// --- ParseProfile ---

// --- readinessNextCommand ---

// --- decorateError ---

func TestDecorateError_NoControls(t *testing.T) {
	err := decorateError(appeval.ErrNoControls)
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	if _, ok := errors.AsType[*ui.UserError](err); !ok {
		t.Fatalf("expected UserError, got %T", err)
	}
}

func TestDecorateError_NoSnapshots(t *testing.T) {
	err := decorateError(appeval.ErrNoSnapshots)
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	if _, ok := errors.AsType[*ui.UserError](err); !ok {
		t.Fatalf("expected UserError, got %T", err)
	}
}

func TestDecorateError_SchemaValidation(t *testing.T) {
	err := decorateError(contractvalidator.ErrSchemaValidationFailed)
	if err == nil {
		t.Fatal("expected non-nil error")
	}
}

func TestDecorateError_Unknown(t *testing.T) {
	orig := errors.New("some unknown error")
	err := decorateError(orig)
	if err != orig { //nolint:errorlint // identity check: decorateError returns same pointer for unknown errors
		t.Fatal("expected original error for unknown error type")
	}
}

// --- Reporter ---

func TestReporter_ReportApply_Pass(t *testing.T) {
	var stdout, stderr bytes.Buffer
	r := &Reporter{
		Stdout:  &stdout,
		Stderr:  &stderr,
		Runtime: ui.NewRuntime(&stdout, &stderr),
	}

	res := applyops.StandardResult{Gate: "ALLOW", SummaryMessage: "No violations found"}
	if err := r.ReportApply(res); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stderr.String(), "No violations found") {
		t.Fatalf("expected success message, got: %s", stderr.String())
	}
}

func TestReporter_ReportApply_Fail(t *testing.T) {
	var stdout, stderr bytes.Buffer
	r := &Reporter{
		Stdout:  &stdout,
		Stderr:  &stderr,
		Runtime: ui.NewRuntime(&stdout, &stderr),
	}

	res := applyops.StandardResult{Gate: "BLOCK", SecurityState: "NON_COMPLIANT"}
	if err := r.ReportApply(res); !errors.Is(err, ui.ErrViolationsFound) {
		t.Fatalf("expected ErrViolationsFound, got: %v", err)
	}
}

func TestReporter_ReportApply_Quiet(t *testing.T) {
	var stdout, stderr bytes.Buffer
	r := &Reporter{
		Stdout:  &stdout,
		Stderr:  &stderr,
		Runtime: ui.NewRuntime(&stdout, &stderr),
		Quiet:   true,
	}

	res := applyops.StandardResult{Gate: "ALLOW", SummaryMessage: "No violations found"}
	if err := r.ReportApply(res); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected no output in quiet mode, got: %s", stderr.String())
	}
}

// TestReporter_ReportApply_QuietStillGates locks in the contract that
// run_standard.go's --new-only path relies on: with Quiet=true and an
// NON_COMPLIANT result, ReportApply must still return ErrViolationsFound
// so the CLI exits non-zero. The new-only path uses Quiet=true on the
// gate Reporter to suppress the duplicate user-facing summary while
// preserving exit-code gating.
func TestReporter_ReportApply_QuietStillGates(t *testing.T) {
	var stdout, stderr bytes.Buffer
	r := &Reporter{
		Stdout:  &stdout,
		Stderr:  &stderr,
		Runtime: ui.NewRuntime(&stdout, &stderr),
		Quiet:   true,
	}
	res := applyops.StandardResult{Gate: "BLOCK", SecurityState: "NON_COMPLIANT"}
	if err := r.ReportApply(res); !errors.Is(err, ui.ErrViolationsFound) {
		t.Fatalf("expected ErrViolationsFound under Quiet=true, got: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected no output in quiet mode, got: %s", stderr.String())
	}
}

// --- SharedOptions.normalize ---

func TestSharedOptions_Normalize(t *testing.T) {
	opts := SharedOptions{
		ControlsDir:     "controls/s3/./",
		ObservationsDir: "obs/../obs/",
	}
	opts.normalize()
	// After normalization, paths should be cleaned
	if strings.Contains(opts.ControlsDir, "/.") {
		t.Fatalf("ControlsDir not cleaned: %q", opts.ControlsDir)
	}
}

func TestSharedOptions_HasScoping(t *testing.T) {
	var nilOpts *SharedOptions
	if nilOpts.HasScoping() {
		t.Error("nil options should not have scoping")
	}

	emptyOpts := &SharedOptions{}
	if emptyOpts.HasScoping() {
		t.Error("empty options should not have scoping")
	}

	withPacks := &SharedOptions{Packs: []string{"aws-baseline"}}
	if !withPacks.HasScoping() {
		t.Error("options with packs should have scoping")
	}

	withServices := &SharedOptions{Services: []string{"iam"}}
	if !withServices.HasScoping() {
		t.Error("options with services should have scoping")
	}

	withBoth := &SharedOptions{Packs: []string{"aws-baseline"}, Services: []string{"iam"}}
	if !withBoth.HasScoping() {
		t.Error("options with both packs and services should have scoping")
	}
}

// --- validateDirsWithConfig ---

// --- ReadinessConfig defaults ---

// --- ParseProfiles ---
