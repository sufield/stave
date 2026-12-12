package trendcmd

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave/internal/cmderr"
)

// predict used time.Now() as its reference, so the same history gave a
// different projection each day. It now measures from the newest
// assessment (2026-01-15 in testdata), so the projection is fixed.
func TestPredictReadiness_UsesNewestAssessmentTime(t *testing.T) {
	out, _, err := PredictReadiness(context.Background(), PredictConfig{
		HistoryDir: "testdata/predict", TargetReadiness: 95, WindowDays: 90, Format: "json",
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ProjectedDate time.Time `json:"projected_date"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 1, 29, 0, 0, 0, 0, time.UTC); !got.ProjectedDate.Equal(want) {
		t.Fatalf("projected_date = %v, want %v", got.ProjectedDate, want)
	}
}

func TestPredictReadiness_NoInputIsInputError(t *testing.T) {
	_, _, err := PredictReadiness(context.Background(), PredictConfig{Format: "json"})
	var ie *cmderr.InputError
	if !errors.As(err, &ie) {
		t.Fatalf("got %v, want *cmderr.InputError", err)
	}
}
