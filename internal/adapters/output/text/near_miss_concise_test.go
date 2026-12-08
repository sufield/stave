package text

import (
	"bytes"
	"strings"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
)

func TestWriteConciseNearMiss_ShowsOnlyTopChainWithHint(t *testing.T) {
	result := evaluation.ComplianceReport{
		NearMissChains: []findings.NearMissChain{
			{ChainID: "CHAIN.A", MissingControl: "CTL.A", Severity: policy.SeverityLow},
			{ChainID: "CHAIN.B", MissingControl: "CTL.B", Severity: policy.SeverityCritical},
			{ChainID: "CHAIN.C", MissingControl: "CTL.C", Severity: policy.SeverityHigh},
		},
	}
	var buf bytes.Buffer
	writeConciseNearMiss(&drawer{w: &buf}, &result)
	out := buf.String()

	if !strings.Contains(out, "Near-Miss Chains: 3") {
		t.Errorf("expected total count, got:\n%s", out)
	}
	if !strings.Contains(out, "CHAIN.B") {
		t.Errorf("expected highest-severity chain CHAIN.B, got:\n%s", out)
	}
	for _, hidden := range []string{"CHAIN.A", "CHAIN.C"} {
		if strings.Contains(out, hidden) {
			t.Errorf("expected %s to be omitted, got:\n%s", hidden, out)
		}
	}
	if !strings.Contains(out, "and 2 more") || !strings.Contains(out, "--format json | jq '.near_miss_chains'") {
		t.Errorf("expected hint for viewing all chains, got:\n%s", out)
	}
}

func TestWriteConciseNearMiss_SingleChainNoHint(t *testing.T) {
	result := evaluation.ComplianceReport{
		NearMissChains: []findings.NearMissChain{
			{ChainID: "CHAIN.A", MissingControl: "CTL.A", Severity: policy.SeverityHigh},
		},
	}
	var buf bytes.Buffer
	writeConciseNearMiss(&drawer{w: &buf}, &result)
	out := buf.String()

	if !strings.Contains(out, "CHAIN.A") {
		t.Errorf("expected CHAIN.A, got:\n%s", out)
	}
	if strings.Contains(out, "more") {
		t.Errorf("expected no hint for a single chain, got:\n%s", out)
	}
}

func TestWriteConciseNearMiss_NoneWritesNothing(t *testing.T) {
	var buf bytes.Buffer
	writeConciseNearMiss(&drawer{w: &buf}, &evaluation.ComplianceReport{})
	if buf.Len() != 0 {
		t.Errorf("expected no output, got:\n%s", buf.String())
	}
}
