package stave_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// Input the user controls (too few assessment files, no input, a bad
// crosswalk document) must surface as ErrInvalidInput, so the CLI exits 2
// ("fix your input") instead of 4 ("Stave is broken").
func TestTrendInputMistakesAreInvalidInput(t *testing.T) {
	ctx := context.Background()
	two := grcHistory(t, 2)
	one := grcHistory(t, 1)
	cases := map[string]func() error{
		"trend too few": func() error {
			_, _, err := stave.TrendReport(ctx, stave.TrendConfig{HistoryDir: two, MinRuns: 3, Format: "json"})
			return err
		},
		"trend no input": func() error { _, _, err := stave.TrendReport(ctx, stave.TrendConfig{Format: "json"}); return err },
		"forecast too few": func() error {
			_, _, err := stave.ForecastPosture(ctx, stave.TrendForecastConfig{HistoryDir: two, Format: "json"})
			return err
		},
		"forecast no input": func() error {
			_, _, err := stave.ForecastPosture(ctx, stave.TrendForecastConfig{Format: "json"})
			return err
		},
		"oscillation too few": func() error {
			_, _, err := stave.ClassifyOscillation(ctx, stave.TrendOscillationConfig{HistoryDir: one, Format: "json"})
			return err
		},
		"oscillation no input": func() error {
			_, _, err := stave.ClassifyOscillation(ctx, stave.TrendOscillationConfig{Format: "json"})
			return err
		},
		"predict too few": func() error {
			_, _, err := stave.PredictReadiness(ctx, stave.TrendPredictConfig{HistoryDir: one, Format: "json"})
			return err
		},
	}
	for name, call := range cases {
		if err := call(); !errors.Is(err, stave.ErrInvalidInput) {
			t.Errorf("%s: want ErrInvalidInput (exit 2), got %v", name, err)
		}
	}
}

func TestResolveCrosswalkBadDocumentIsInvalidInput(t *testing.T) {
	now := time.Now()
	for name, raw := range map[string]string{
		"empty":     "",
		"malformed": "checks: [unclosed",
		"bad field": "nonsense: 1\n",
	} {
		if _, err := stave.ResolveCrosswalk([]byte(raw), nil, nil, now); !errors.Is(err, stave.ErrInvalidInput) {
			t.Errorf("%s crosswalk: want ErrInvalidInput (exit 2), got %v", name, err)
		}
	}
	if _, err := stave.ResolveCrosswalk([]byte("checks: {}\n"), []string{"no_such_framework"}, nil, now); !errors.Is(err, stave.ErrInvalidInput) {
		t.Errorf("unknown framework: want ErrInvalidInput (exit 2), got %v", err)
	}
}
