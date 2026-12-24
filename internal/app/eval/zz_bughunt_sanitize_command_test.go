package eval

import (
	"testing"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
)

type mockSanitizer struct {
	noopSanitizer
}

func (mockSanitizer) ID(s string) string {
	if s == "sensitive-arn" {
		return "masked-id"
	}
	return s
}

// The fix plan's target names the asset, so sanitization must mask it.
func TestBugHunt_SanitizeFinding_SanitizesPlanTarget(t *testing.T) {
	f := remediation.Finding{
		AssetID: "sensitive-arn",
		RemediationPlan: &evaluation.RemediationPlan{
			Target: evaluation.RemediationTarget{AssetID: "sensitive-arn"},
		},
	}

	sanitized := sanitizeFinding(&f, mockSanitizer{})

	if sanitized.RemediationPlan == nil {
		t.Fatal("expected RemediationPlan to be present")
	}
	if got := sanitized.RemediationPlan.Target.AssetID; got != "masked-id" {
		t.Errorf("plan target = %q, want masked-id", got)
	}
}
