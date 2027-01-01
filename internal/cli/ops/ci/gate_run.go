package ci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sufield/stave/internal/adapters/acknowledgment"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	"github.com/sufield/stave/internal/app/eval/cache"

	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/util/jsonutil"
	"github.com/sufield/stave/internal/util/strutil"
	"github.com/sufield/stave/pkg/stave"
)

// GateRunConfig parameterizes [RunGateResult]. It mirrors the `stave ci gate`
// flags. Policy / MaxUnsafe defaults are resolved from STAVE_* env vars by the
// caller before this is built.
type GateRunConfig struct {
	Policy          string
	InPath          string    // "-" reads the evaluation from Stdin
	Stdin           io.Reader // used only when InPath is "-"
	BaselinePath    string
	Controls        controlset.Spec
	ObservationsDir string
	MaxUnsafe       string // raw duration
	AcceptanceFile  string // file written by stave exempt; "" = none
	EvalTime        string // RFC3339 reference time for the verdict; empty = wall clock
	Format          string // text | json
}

// EnforcementGatePolicies returns the supported CI failure policy names (for
// shell completion).
func EnforcementGatePolicies() []string { return AllEnforcementGates() }

// RunGateResult applies a CI failure policy to an evaluation artifact and renders the gate verdict (text | json). It
// returns the rendered bytes, any operator warnings (to be shown on stderr),
// and the full [GateResult], so a caller can tell a definite failure (exit 3)
// from an indeterminate one ([GateResult.IsIndeterminate], exit 5). Invalid
// policy / flags inputs wrap [ErrInvalidInput] (exit 2); the
// underlying gate failure stays plain (exit 4). It is the library entry
// point behind `stave ci gate`.
//
// --eval-time sets the reference time for the verdict (checked_at and the
// overdue policy's deadline math). --sanitize does not affect the verdict.
func RunGateResult(ctx context.Context, cfg GateRunConfig) (output []byte, warnings []string, result *stave.GateResult, err error) {
	policy, err := ParseEnforcementGate(cfg.Policy)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid policy: %w: %w", err, stave.ErrInvalidInput)
	}

	maxUnsafe, err := kernel.ParseDuration(cfg.MaxUnsafe)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --max-unsafe %q: %w: %w", cfg.MaxUnsafe, err, stave.ErrInvalidInput)
	}

	var evalTime time.Time
	if cfg.EvalTime != "" {
		t, perr := time.Parse(time.RFC3339, cfg.EvalTime)
		if perr != nil {
			return nil, nil, nil, fmt.Errorf("parse --eval-time %q: %w: %w", cfg.EvalTime, perr, stave.ErrInvalidInput)
		}
		evalTime = t.UTC()
	}

	format, err := parseGateFormat(cfg.Format)
	if err != nil {
		return nil, nil, nil, err
	}

	gc := stave.GateConfig{
		Policy:          stave.GatePolicy(policy),
		EvaluationPath:  fsutil.CleanUserPath(cfg.InPath),
		BaselinePath:    fsutil.CleanUserPath(cfg.BaselinePath),
		ControlsDir:     cfg.Controls.Path(),
		ObservationsDir: fsutil.CleanUserPath(cfg.ObservationsDir),
		MaxUnsafe:       maxUnsafe,
		EvalTime:        evalTime,
		CacheDir:        cache.CLIDir(cfg.EvalTime != ""),
	}
	gc.ExcludedControls = cfg.Controls.Exclude
	if cfg.InPath == "-" {
		gc.EvaluationPath, gc.Evaluation = "", cfg.Stdin
	}
	if stave.GatePolicy(policy) == stave.GateFailOnOverdueUpcoming {
		if gc.Controls, err = cfg.Controls.Load(ctx, nil); err != nil {
			return nil, nil, nil, err //nolint:wrapcheck // controlset errors carry the fix
		}
		if cfg.AcceptanceFile != "" {
			accepted, aerr := acknowledgment.Load(cfg.AcceptanceFile)
			if aerr != nil {
				return nil, nil, nil, fmt.Errorf("load --acknowledgment-file: %w: %w", aerr, stave.ErrInvalidInput)
			}
			gc.ExemptionRules, gc.AcknowledgmentRules, gc.ExceptionRules = accepted.Exemptions, accepted.Acknowledgments, accepted.Exceptions
		}
	}
	result, err = stave.Gate(ctx, gc)
	if errors.Is(err, stave.ErrNoSnapshots) {
		err = fmt.Errorf("%w: %w", err, stave.ErrInvalidInput)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("run gate: %w", err)
	}

	out, err := gateRenderResult(format, result)
	if err != nil {
		return nil, nil, nil, err
	}
	return out, warnings, result, nil
}

// gateJSONDoc is the JSON wire-format envelope. Field names + time encoding
// match the prior gate.EvaluateResponse shape so CI scripts keep working.
type gateJSONDoc struct {
	Policy            string    `json:"policy"`
	Pass              bool      `json:"pass"`
	Reason            string    `json:"reason"`
	CheckedAt         time.Time `json:"checked_at"`
	CurrentViolations int       `json:"current_violations,omitempty"`
	NewViolations     int       `json:"new_violations,omitempty"`
	OverdueUpcoming   int       `json:"overdue_upcoming,omitempty"`
	Indeterminate     int       `json:"indeterminate,omitempty"`
	UnevaluatedAssets int       `json:"unevaluated_assets"`
	NotChecked        []string  `json:"not_checked,omitempty"`
}

// gateRenderResult renders the gate verdict. Text honors quiet (exit-code
// only); JSON always emits its wire format so downstream gates can parse it.
func gateRenderResult(format string, result *stave.GateResult) ([]byte, error) {
	var buf bytes.Buffer
	switch format {
	case "json":
		if err := jsonutil.WriteIndented(&buf, gateJSONDoc{
			Policy:            string(result.Policy),
			Pass:              result.Passed,
			Reason:            result.Reason,
			CheckedAt:         result.CheckedAt,
			CurrentViolations: result.CurrentViolations,
			NewViolations:     result.NewViolations,
			OverdueUpcoming:   result.OverdueCount,
			Indeterminate:     result.Indeterminate,
			UnevaluatedAssets: result.UnevaluatedAssets,
			NotChecked:        result.NotChecked,
		}); err != nil {
			return nil, fmt.Errorf("write output: %w", err)
		}
	case "text":
		if _, err := fmt.Fprintf(&buf, "Gate %s (%s): %s\n", result.PassLabel(), result.Policy, result.Reason); err != nil {
			return nil, err
		}
		if n := result.UnevaluatedAssets; n > 0 {
			noun := "assets are"
			if n == 1 {
				noun = "asset is"
			}
			fmt.Fprintf(&buf, "%d %s not evaluated by any control, so this verdict says nothing about them\n", n, noun)
		}
		for _, what := range result.NotChecked {
			fmt.Fprintf(&buf, "Not checked: %s\n", what)
		}
	}
	return buf.Bytes(), nil
}

// parseGateFormat normalizes the --format value to "text" or "json".
func parseGateFormat(raw string) (string, error) {
	switch strutil.ToLowerTrim(raw) {
	case "text", "":
		return "text", nil
	case "json":
		return "json", nil
	}
	return "", fmt.Errorf("unsupported format %q (expected: text | json): %w", raw, stave.ErrInvalidInput)
}
