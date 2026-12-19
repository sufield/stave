package eval

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
)

// Finding, issue and chain IDs are unkeyed hashes of the raw asset ID.
// Left as-is in sanitized output they let a reader confirm a guessed
// asset name offline, so --sanitize must mask them too, consistently,
// so issues still point at the right findings.
func TestEnrich_SanitizesFindingAndIssueIDs(t *testing.T) {
	const fid = kernel.FindingID("sha256:1111111111111111")
	enricher := &stubEnricher{findings: []remediation.Finding{{
		Finding: evaluation.Finding{FindingID: fid, AssetID: asset.ID("arn:aws:s3:::acme-prod")},
	}}}
	res := &evaluation.ComplianceReport{
		Issues: []evaluation.Issue{{
			IssueID:           kernel.IssueID("sha256:2222222222222222"),
			AssetID:           asset.ID("arn:aws:s3:::acme-prod"),
			HeadlineFindingID: fid,
			MemberFindingIDs:  []kernel.FindingID{fid},
		}},
		ChainFindings: []findings.CompoundFinding{{
			FindingID: kernel.FindingID("sha256:3333333333333333"),
			AssetID:   asset.ID("arn:aws:s3:::acme-prod"),
		}},
	}

	enriched, err := Enrich(enricher, stubSanitizer{}, res)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}

	wantFID := kernel.FindingID("ID:" + string(fid))
	if got := enriched.Findings[0].FindingID; got != wantFID {
		t.Errorf("finding_id = %q, want %q", got, wantFID)
	}
	issue := enriched.Result.Issues[0]
	if got, want := issue.IssueID, kernel.IssueID("ID:sha256:2222222222222222"); got != want {
		t.Errorf("issue_id = %q, want %q", got, want)
	}
	if issue.HeadlineFindingID != wantFID {
		t.Errorf("headline_finding_id = %q, want %q", issue.HeadlineFindingID, wantFID)
	}
	if len(issue.MemberFindingIDs) != 1 || issue.MemberFindingIDs[0] != wantFID {
		t.Errorf("member_finding_ids = %v, want [%s]", issue.MemberFindingIDs, wantFID)
	}
	if got, want := enriched.Result.ChainFindings[0].FindingID, kernel.FindingID("ID:sha256:3333333333333333"); got != want {
		t.Errorf("chain finding_id = %q, want %q", got, want)
	}
	// The input report must not be mutated.
	if res.Issues[0].MemberFindingIDs[0] != fid {
		t.Error("Enrich mutated the caller's report")
	}
}
