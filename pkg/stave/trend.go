package stave

import (
	"context"
	"errors"
	"fmt"

	"github.com/sufield/stave/pkg/stave/internal/cmderr"
	"github.com/sufield/stave/pkg/stave/internal/trendcmd"
)

// TrendConfig parameterizes [TrendReport]. Mirrors the `stave-grc trend` flags.
// Used by: stave-grc.
type TrendConfig = trendcmd.TrendConfig

// TrendPredictConfig parameterizes [PredictReadiness].
// Used by: stave-grc.
type TrendPredictConfig = trendcmd.PredictConfig

// TrendForecastConfig parameterizes [ForecastPosture].
// Used by: stave-grc.
type TrendForecastConfig = trendcmd.ForecastConfig

// TrendOscillationConfig parameterizes [ClassifyOscillation].
// Used by: stave-grc.
type TrendOscillationConfig = trendcmd.OscillationConfig

// TrendReport computes the compliance posture-trend report across a sequence
// of assessment files and renders it (table | json | openmetrics |
// executive-summary), returning the rendered bytes plus per-file load
// warnings (for stderr). All failures stay plain (exit 4) — matching the
// pre-facade `stave-grc trend`, which never wrapped its errors. It is the library
// entry point behind `stave-grc trend`.
// Used by: stave-grc.
func TrendReport(ctx context.Context, cfg TrendConfig) (output []byte, warnings []string, err error) {
	return trendcmd.TrendReport(ctx, cfg) //nolint:wrapcheck // engine already wrapped; preserve exit 4 for every error.
}

// PredictReadiness estimates the compliance-readiness achievement date and
// renders it (text | json). Returns bytes + load warnings. An unknown format
// wraps [ErrInvalidInput] (exit 2, matching the subcommand's ui.UserError);
// other failures stay plain (exit 4). Library entry point behind
// `stave-grc trend predict`.
// Used by: stave-grc.
func PredictReadiness(ctx context.Context, cfg TrendPredictConfig) (output []byte, warnings []string, err error) {
	return mapTrendInputErr(trendcmd.PredictReadiness(ctx, cfg))
}

// ForecastPosture projects the posture-score trajectory and renders it
// (table | json). Returns bytes + load warnings. Unknown format wraps
// [ErrInvalidInput] (exit 2); other failures stay plain (exit 4). Library
// entry point behind `stave-grc trend forecast`.
// Used by: stave-grc.
func ForecastPosture(ctx context.Context, cfg TrendForecastConfig) (output []byte, warnings []string, err error) {
	return mapTrendInputErr(trendcmd.ForecastPosture(ctx, cfg))
}

// ClassifyOscillation classifies violation oscillation patterns and renders
// them (table | json). Returns bytes + load warnings. Unknown format wraps
// [ErrInvalidInput] (exit 2); other failures stay plain (exit 4). Library
// entry point behind `stave-grc trend oscillation`.
// Used by: stave-grc.
func ClassifyOscillation(ctx context.Context, cfg TrendOscillationConfig) (output []byte, warnings []string, err error) {
	return mapTrendInputErr(trendcmd.ClassifyOscillation(ctx, cfg))
}

// mapTrendInputErr re-wraps a cmderr.InputError (unknown --format on a
// subcommand) with ErrInvalidInput so the CLI exits 2; everything else passes
// through plain (exit 4).
func mapTrendInputErr(output []byte, warnings []string, err error) ([]byte, []string, error) {
	if err != nil {
		if ie, ok := errors.AsType[*cmderr.InputError](err); ok {
			return nil, warnings, fmt.Errorf("%w: %w", ie.Err, ErrInvalidInput)
		}
		return nil, warnings, err //nolint:wrapcheck // engine already wrapped; preserve exit 4.
	}
	return output, warnings, nil
}
