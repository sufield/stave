package diff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/controlset"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	outjson "github.com/sufield/stave/internal/adapters/output/json"
	appcomparison "github.com/sufield/stave/internal/app/comparison"
	"github.com/sufield/stave/internal/chaindata"
	"github.com/sufield/stave/internal/core/capabilities"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/sanitize"
)

// VerifyConfig parameterizes [VerifyRemediation]. It mirrors the
// `stave diff` flags (for two observation directories) plus the global --sanitize / --path-mode settings.
type VerifyConfig struct {
	BeforeDir   string
	AfterDir    string
	Controls    controlset.Spec
	MaxUnsafe   string // raw duration, e.g. "168h", "7d", or ""
	EvalTime    string // RFC3339 override, or "" for wall clock
	SanitizeIDs bool
	PathMode    string // "" base, "full"

	// Progress is an optional per-stage progress hook (label -> done func).
	// nil disables progress (the default for non-CLI callers).
	Progress func(label string) func()
}

// VerifyOutcome sums up a verification.
type VerifyOutcome string

// The outcomes of a verification.
const (
	VerifyFixed      VerifyOutcome = "fixed"      // everything was seen and is fixed
	VerifyViolations VerifyOutcome = "violations" // findings remain or appeared
	VerifyUnproven   VerifyOutcome = "unproven"   // none remain, but some are not seen or undecided
)

// VerifyRemediation runs the same controls against the before- and after-
// remediation observation directories and renders the comparison report
// (resolved / remaining / introduced findings, and those not known to be
// fixed) as JSON, returning the rendered bytes and the outcome, which the
// caller maps to the exit code; the report is rendered regardless.
// Load/parse/evaluation failures stay plain (exit 4). It is the library
// entry point behind `stave diff` on two observation directories.
func VerifyRemediation(ctx context.Context, cfg VerifyConfig) (output []byte, outcome VerifyOutcome, err error) {
	maxUnsafe, err := kernel.ParseDuration(cfg.MaxUnsafe)
	if err != nil {
		return nil, "", fmt.Errorf("parse max-unsafe duration: %w", err)
	}

	clock, err := resolveVerifyClock(cfg.EvalTime)
	if err != nil {
		return nil, "", err
	}

	celEval, err := stavecel.NewPredicateEval()
	if err != nil {
		return nil, "", fmt.Errorf("init CEL evaluator: %w", err)
	}

	sanitizer := sanitize.Policy{SanitizeIDs: cfg.SanitizeIDs, PathMode: sanitize.PathMode(cfg.PathMode)}.NewSanitizer()

	// The embedded chain catalog, as stave apply uses by default.
	chains, err := ctlyaml.LoadChainsFS(chaindata.FS, "embedded", capabilities.Builtin())
	if err != nil {
		return nil, "", fmt.Errorf("load embedded chains: %w", err)
	}

	// These chains are built in: they may name built-in controls that
	// --controls did not load.
	unloaded, err := cfg.Controls.UnloadedBuiltinIDs()
	if err != nil {
		return nil, "", err //nolint:wrapcheck // already says what failed
	}

	var buf bytes.Buffer
	perr := appcomparison.PerformComparison(ctx, appcomparison.WorkflowDeps{
		LoadPolicies: func(ctx context.Context, _ string) ([]policy.ControlDefinition, error) {
			return cfg.Controls.Load(ctx, os.Stderr) //nolint:wrapcheck // controlset errors carry the fix
		},
		NewObservationRepo: func() (appcontracts.ObservationRepository, error) {
			return observations.NewObservationLoader(), nil
		},
		PublishComparison: func(w io.Writer, a *report.Comparison) error {
			return outjson.WriteVerification(w, a)
		},
		BeginStage: cfg.Progress,
	}, appcomparison.Request{
		ChainDefs:       chains,
		KnownControlIDs: append(cfg.Controls.ExcludedIDs(), unloaded...),
		BaselineSource:  cfg.BeforeDir,
		TargetSource:    cfg.AfterDir,
		PolicySource:    cfg.Controls.String(),
		SLAThreshold:    maxUnsafe,
		Clock:           clock,
		Sanitizer:       sanitizer,
		Stdout:          &buf,
		PredicateEval:   celEval,
	})
	switch {
	case perr == nil:
		return buf.Bytes(), VerifyFixed, nil
	case errors.Is(perr, appcontracts.ErrViolationsFound):
		return buf.Bytes(), VerifyViolations, nil
	case errors.Is(perr, appcomparison.ErrUnproven):
		return buf.Bytes(), VerifyUnproven, nil
	}
	return nil, "", perr //nolint:wrapcheck // app layer already wrapped; preserve exit 4.
}

// resolveVerifyClock mirrors the CLI clock resolution: empty defers to the
// wall clock; otherwise an RFC3339 instant pins a fixed clock.
func resolveVerifyClock(raw string) (ports.Clock, error) {
	if raw == "" {
		return ports.RealClock{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, fmt.Errorf("parse --eval-time: %w", err)
	}
	return ports.FixedClock(t), nil
}
