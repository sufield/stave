package stave_test

import (
	"errors"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func week(start float64) []float64 {
	out := make([]float64, 7)
	for i := range out {
		out[i] = start + float64(i)
	}
	return out
}

func TestComputePostureForecast_ProjectsTrend(t *testing.T) {
	got, err := stave.ComputePostureForecast(stave.PostureForecastInput{
		ScoreHistory:      week(70),
		HorizonDays:       3,
		SLADeadlinesHours: map[stave.Severity]float64{stave.SeverityCritical: 24},
		MTTRHistoryHours:  map[stave.Severity][]float64{stave.SeverityCritical: week(10)},
	})
	if err != nil {
		t.Fatalf("ComputePostureForecast: %v", err)
	}
	// Scores rise one point a day from 70 to 76; three days on is 79.
	if s := float64(got.Projected.PostureScore); s < 78.99 || s > 79.01 {
		t.Errorf("projected score = %v, want 79", s)
	}
	if len(got.SLAProj) != 1 {
		t.Fatalf("SLA projections = %d, want 1 (critical)", len(got.SLAProj))
	}
}

func TestComputePostureForecast_BadInputIsInvalidInput(t *testing.T) {
	cases := map[string]stave.PostureForecastInput{
		"fewer than 7 days": {ScoreHistory: []float64{1, 2, 3}},
		"negative horizon":  {ScoreHistory: week(1), HorizonDays: -1},
		"unknown severity": {
			ScoreHistory:      week(1),
			SLADeadlinesHours: map[stave.Severity]float64{"urgent": 1},
		},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := stave.ComputePostureForecast(in)
			if !errors.Is(err, stave.ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
}
