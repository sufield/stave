// Command verify_against_core reads the same input.json the
// Python script consumes, runs stave.ComputePostureForecast (the
// calculation behind `stave trend forecast`), and writes core.json.
// The example's run.sh then compares external.json with core.json to
// show the Python port matches Stave (within float-rounding tolerance;
// Go may fuse multiply-adds on arm64).
//
// Run with `go run verify_against_core.go input.json output.json`.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/sufield/stave/pkg/stave"
)

type inputShape struct {
	ScoreHistory      []float64                    `json:"score_history"`
	HorizonDays       int                          `json:"horizon_days"`
	SLADeadlinesHours map[stave.Severity]float64   `json:"sla_deadlines_hours"`
	MTTRHistoryHours  map[stave.Severity][]float64 `json:"mttr_history_hours"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: %s <input.json> <output.json>\n", os.Args[0])
		os.Exit(2)
	}
	inData, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read input: %v\n", err)
		os.Exit(1)
	}
	var in inputShape
	if err := json.Unmarshal(inData, &in); err != nil {
		fmt.Fprintf(os.Stderr, "parse input: %v\n", err)
		os.Exit(1)
	}

	result, err := stave.ComputePostureForecast(stave.PostureForecastInput{
		ScoreHistory:      in.ScoreHistory,
		HorizonDays:       in.HorizonDays,
		SLADeadlinesHours: in.SLADeadlinesHours,
		MTTRHistoryHours:  in.MTTRHistoryHours,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "forecast: %v\n", err)
		os.Exit(2)
	}
	outBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], append(outBytes, '\n'), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write output: %v\n", err)
		os.Exit(1)
	}
}
