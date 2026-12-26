package text

import (
	"strings"
	"testing"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
)

// Every row and finding layout must say that a finding is accepted, by whom
// and until when, and must not say it for an active one.
func TestFindingWriter_MarksAcceptedFindings(t *testing.T) {
	expires, err := policy.ParseExpiryDate("2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	ack := &evaluation.Suppression{Kind: "acknowledgment", AcknowledgedBy: "ciso\x1b[2J", Expires: expires, Valid: true}
	lapsed := &evaluation.Suppression{Kind: "acknowledgment", AcknowledgedBy: "ciso", Valid: false, InvalidReason: evaluation.SuppressionInvalidExpired}
	const ackLine = "ACCEPTED by ciso[2J (expires: 2026-12-31)"
	for _, tc := range []struct {
		name   string
		status evaluation.FindingStatus
		sup    *evaluation.Suppression
		want   string
	}{
		{"acknowledgment", evaluation.FindingSuppressed, ack, ackLine},
		{"exception", evaluation.FindingSuppressed, &evaluation.Suppression{Kind: "exemption", Expires: expires, Valid: true},
			"ACCEPTED (no name recorded, expires: 2026-12-31)"},
		{"no expiry", evaluation.FindingSuppressed, &evaluation.Suppression{Kind: "acknowledgment", AcknowledgedBy: "ciso", Valid: true},
			"ACCEPTED by ciso (expires: never)"},
		{"active", evaluation.FindingActive, nil, ""},
		{"lapsed", evaluation.FindingActive, lapsed, ""},
	} {
		for _, exp := range []evaluation.Exploitability{evaluation.ExploitabilityExploitable, evaluation.ExploitabilityOneAway, ""} {
			for _, verbose := range []bool{false, true} {
				f := evaluation.Finding{ControlID: "CTL.S3.PUBLIC.001", AssetID: "bucket", Status: tc.status, Suppression: tc.sup, Exploitability: exp}
				out, err := (&FindingWriter{Verbose: verbose}).MarshalFindings(&appcontracts.EnrichedResult{
					Result:   evaluation.ComplianceReport{Findings: []evaluation.Finding{f}},
					Findings: []appcontracts.EnrichedFinding{{Finding: f}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if tc.want == "" && strings.Contains(string(out), "ACCEPTED") || !strings.Contains(string(out), tc.want) {
					t.Errorf("%s exploitability=%q verbose=%v: want %q in:\n%s", tc.name, exp, verbose, tc.want, out)
				}
			}
		}
	}
}
