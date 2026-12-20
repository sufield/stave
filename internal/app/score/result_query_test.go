package score

import (
	"strings"
	"testing"
)

// stave-grc's score renderer reads these Result and ScoreMover helpers.
func TestResultTrendAndBand(t *testing.T) {
	var r Result
	if r.HasTrend() {
		t.Error("no trend points: HasTrend must be false")
	}
	if dir, net := r.TrendDirection(); dir != "STABLE" || net != 0 {
		t.Errorf("no trend: got %s %.1f, want STABLE 0", dir, net)
	}
	r.Trend = []TrendPoint{{Score: 60}, {Score: 70}}
	if dir, net := r.TrendDirection(); !r.HasTrend() || dir != "IMPROVING" || net != 10 {
		t.Errorf("rising trend: got %s %.1f", dir, net)
	}
	r.Trend = []TrendPoint{{Score: 70}, {Score: 60}}
	if dir, _ := r.TrendDirection(); dir != "DECLINING" {
		t.Errorf("falling trend: got %s", dir)
	}

	for band, want := range map[RubricBand]int{BandStrong: 4, BandAdequate: 3, BandNeedsAttention: 2, BandAtRisk: 1, "critical": 0} {
		r.RubricBand = band
		if got := r.RubricBandNumeric(); got != want {
			t.Errorf("RubricBandNumeric(%s) = %d, want %d", band, got, want)
		}
	}
	_ = r.HasMovers()
}

func TestScoreMoverLabel(t *testing.T) {
	cases := map[MoverComponent]string{
		MoverSeverity: "3 findings currently failing",
		MoverSLA:      "3 SLA breach(es)",
		MoverChain:    "3 active compound chain(s)",
		MoverCoverage: "Framework coverage 3%",
	}
	for c, want := range cases {
		if got := (ScoreMover{Component: c, Count: 3}).Label(); got != want {
			t.Errorf("Label(%s) = %q, want %q", c, got, want)
		}
	}
	if got := (ScoreMover{Component: "other", Count: 3}).Label(); !strings.Contains(got, "other") {
		t.Errorf("unknown component label %q does not name the component", got)
	}
}
