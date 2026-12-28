package compose

import (
	"cmp"
	"fmt"
	"time"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/cli/ui"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// EvalContextRequest groups the raw CLI values for common evaluation setup.
// Commands fill in the fields they need; unused fields use zero values.
type EvalContextRequest struct {
	// Directory paths (raw flag values).
	ObservationsDir string
	ObsSource       string // --observations, or the variable that gave the value

	// Common flag values (raw strings).
	MaxUnsafeDuration string
	EvalTimeRaw       string
	Format            string

	// Options — control which resolution steps run.
	SkipDirChecks              bool // take paths as given: no builtin fallback, no dir checks (single-file lint)
	SkipObservationsValidation bool // skip observations dir existence check (e.g., stdin)
	SkipMaxUnsafe              bool // skip --max-unsafe parsing
	SkipClock                  bool // skip --eval-time / clock resolution
	SkipFormat                 bool // skip --format parsing
}

// EvalContext holds resolved evaluation parameters. Fields are populated
// based on which resolution steps were requested (see Skip* fields above).
type EvalContext struct {
	// Resolved directory path (cleaned).
	ObservationsDir string

	// Parsed common flag values.
	MaxUnsafe time.Duration
	Clock     ports.Clock
	EvalTime  time.Time
	Format    appcontracts.OutputFormat
}

// PrepareEvaluationContext resolves common evaluation parameters from raw CLI
// flags. This centralizes the repeated setup that most evaluation commands
// perform: path cleaning, directory validation,
// and common flag parsing.
//
// The function is cobra-free — callers extract flag-changed booleans from
// cobra before calling. This makes the function testable without a command tree.
func PrepareEvaluationContext(req EvalContextRequest) (EvalContext, error) {
	var ec EvalContext

	if err := resolvePaths(&ec, req); err != nil {
		return EvalContext{}, err
	}
	if err := resolveFlags(&ec, req); err != nil {
		return EvalContext{}, err
	}

	return ec, nil
}

// resolvePaths cleans and validates the observations path. Controls are
// resolved by ControlFlags.
func resolvePaths(ec *EvalContext, req EvalContextRequest) error {
	ec.ObservationsDir = fsutil.CleanUserPath(req.ObservationsDir)
	if req.SkipDirChecks || req.SkipObservationsValidation {
		return nil
	}
	if err := dircheck.ValidateFlagDir(cmp.Or(req.ObsSource, "--observations"), ec.ObservationsDir, ui.ErrHintObservationsNotAccessible); err != nil {
		return fmt.Errorf("validate observations dir: %w", err)
	}
	return nil
}

// resolveFlags parses common flag values (max-unsafe, clock, format).
func resolveFlags(ec *EvalContext, req EvalContextRequest) error {
	if !req.SkipMaxUnsafe {
		dur, err := cliflags.ParseDurationFlag(req.MaxUnsafeDuration, "--max-unsafe")
		if err != nil {
			return ui.WithHint(err, ui.ErrHintInvalidMaxUnsafe)
		}
		ec.MaxUnsafe = dur
	}

	if !req.SkipClock {
		clock, err := ResolveClock(req.EvalTimeRaw)
		if err != nil {
			return err
		}
		ec.Clock = clock

		now, err := ResolveEvalTime(req.EvalTimeRaw)
		if err != nil {
			return err
		}
		ec.EvalTime = now
	}

	if !req.SkipFormat {
		format, err := ResolveFormatValue(req.Format)
		if err != nil {
			return err
		}
		ec.Format = format
	}
	return nil
}
