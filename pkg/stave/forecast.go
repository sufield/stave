package stave

import (
	"fmt"

	"github.com/sufield/stave/internal/app/forecast"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// PostureForecast is a linear projection of the posture score and of
// mean time to remediate (MTTR) against each severity's deadline. It is
// the result `stave-grc trend forecast --format json` prints.
type PostureForecast = forecast.Result

// PostureForecastInput is the series ComputePostureForecast projects.
type PostureForecastInput struct {
	// ScoreHistory is one posture score (0-100) per day, oldest first.
	// At least 7 days are required.
	ScoreHistory []float64
	// HorizonDays is how many days ahead to project; 0 or more.
	HorizonDays int
	// SLADeadlinesHours maps a severity to its remediation deadline in hours.
	SLADeadlinesHours map[Severity]float64
	// MTTRHistoryHours maps a severity to its MTTR per day, in hours.
	MTTRHistoryHours map[Severity][]float64
}

// ComputePostureForecast fits a line to the score and MTTR histories and
// projects them HorizonDays ahead. It is the calculation behind
// `stave-grc trend forecast`, taking the series directly instead of reading
// evaluation files. Bad input (fewer than 7 days, a negative horizon, an
// unknown severity) wraps [ErrInvalidInput].
//
// Callers: examples/external-forecast/verify_against_core.go, which run.sh
// starts with go run, outside the module build.
func ComputePostureForecast(in PostureForecastInput) (*PostureForecast, error) {
	sla, err := forecastSeverityMap("SLADeadlinesHours", in.SLADeadlinesHours)
	if err != nil {
		return nil, err
	}
	mttr, err := forecastSeverityMap("MTTRHistoryHours", in.MTTRHistoryHours)
	if err != nil {
		return nil, err
	}
	history := make(forecast.ScoreHistory, len(in.ScoreHistory))
	for i, v := range in.ScoreHistory {
		history[i] = forecast.PostureScore(v)
	}
	result, err := forecast.Compute(forecast.Input{
		ScoreHistory: history,
		HorizonDays:  forecast.HorizonDays(in.HorizonDays),
		SLADeadlines: sla,
		MTTRHistory:  mttr,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", err, ErrInvalidInput)
	}
	return result, nil
}

// forecastSeverityMap converts public severity keys to the engine's enum.
func forecastSeverityMap[V any](field string, in map[Severity]V) (map[policy.Severity]V, error) {
	out := make(map[policy.Severity]V, len(in))
	for k, v := range in {
		sev, err := policy.ParseSeverity(string(k))
		if err != nil || !sev.IsValid() {
			return nil, fmt.Errorf("%s: unknown severity %q; use one of info, low, medium, high, critical: %w",
				field, k, ErrInvalidInput)
		}
		out[sev] = v
	}
	return out, nil
}
