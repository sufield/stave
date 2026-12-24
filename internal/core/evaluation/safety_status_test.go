package evaluation

import (
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/findings"
)

func TestDeriveSecurityState(t *testing.T) {
	tests := []struct {
		name       string
		violations int
		unproven   bool
		risks      []findings.ThresholdItem
		want       SecurityState
	}{
		{
			name:       "no violations nil risks",
			violations: 0,
			risks:      nil,
			want:       StateCompliant,
		},
		{
			name:       "no violations empty risks",
			violations: 0,
			risks:      []findings.ThresholdItem{},
			want:       StateCompliant,
		},
		{
			name:       "no violations upcoming risk",
			violations: 0,
			risks:      []findings.ThresholdItem{{Status: findings.StatusUpcoming}},
			want:       StateAtRisk,
		},
		{
			name:       "no violations due now risk",
			violations: 0,
			risks:      []findings.ThresholdItem{{Status: findings.StatusDueNow}},
			want:       StateAtRisk,
		},
		{
			name:       "no violations overdue risk",
			violations: 0,
			risks:      []findings.ThresholdItem{{Status: findings.StatusOverdue}},
			want:       StateAtRisk,
		},
		{
			name:       "violations with risks",
			violations: 3,
			risks:      []findings.ThresholdItem{{Status: findings.StatusUpcoming}},
			want:       StateNonCompliant,
		},
		{
			name:       "violations nil risks",
			violations: 1,
			risks:      nil,
			want:       StateNonCompliant,
		},
		{
			name:     "no violations but unproven",
			unproven: true,
			want:     StateInconclusive,
		},
		{
			name:     "unproven outranks at risk",
			unproven: true,
			risks:    []findings.ThresholdItem{{Status: findings.StatusUpcoming}},
			want:     StateInconclusive,
		},
		{
			name:       "violations outrank unproven",
			violations: 1,
			unproven:   true,
			want:       StateNonCompliant,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DeriveSecurityState(tt.violations > 0, tt.unproven, tt.risks)
			if got != tt.want {
				t.Fatalf("DeriveSecurityState(%d, %v) = %q, want %q", tt.violations, tt.risks, got, tt.want)
			}
		})
	}
}

// INCONCLUSIVE does not block: the CLI exits 5 for it, not 3.
func TestEnforcementInconclusiveIsAdvisory(t *testing.T) {
	out := EnforcementPolicy{}.Evaluate(StateInconclusive)
	if out.Signal != LevelAdvisory {
		t.Fatalf("signal = %s, want ADVISORY", out.Signal)
	}
	if msg := out.SummaryMessage(); !strings.Contains(msg, "not proven") {
		t.Fatalf("message = %q", msg)
	}
	if got := (EnforcementPolicy{StrictMode: true}).Evaluate(StateInconclusive).Signal; got != LevelBlock {
		t.Fatalf("strict mode signal = %s, want BLOCK", got)
	}
}
