package stave_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

const oneUserSnapshot = `{"schema_version":"obs.v0.1","captured_at":"2026-01-15T00:00:00Z","source":"local",
"assets":[{"id":"arn:aws:iam::000000000000:user/dev","type":"aws_iam_user","vendor":"aws",
"properties":{"identity":{"kind":"user","escalation":{"create_policy_version":{"present":true}}}}}]}`

// Apply evaluates an in-memory snapshot, scoped to a control prefix,
// without chains, and reports what it could not decide.
func TestApply_InMemorySnapshotScopedNoChains(t *testing.T) {
	a, err := stave.Apply(context.Background(), stave.Config{
		Snapshot:        strings.NewReader(oneUserSnapshot),
		EvalTime:        time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
		ControlIDPrefix: "CTL.IAM.",
		SkipChains:      true,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	found := false
	for _, f := range a.Findings {
		if !strings.HasPrefix(string(f.ControlID), "CTL.IAM.") {
			t.Errorf("finding %s is outside the CTL.IAM. prefix", f.ControlID)
		}
		if f.ControlID == "CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001" {
			found = true
		}
	}
	if !found {
		t.Error("CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001 did not fire")
	}
	if len(a.ChainFindings) != 0 {
		t.Errorf("SkipChains set, but got %d chain findings", len(a.ChainFindings))
	}
	if len(a.Indeterminate) == 0 {
		t.Error("controls missing their fields should be reported as indeterminate")
	}
}

func TestApply_NeedsExactlyOneInput(t *testing.T) {
	for name, cfg := range map[string]stave.Config{
		"neither": {},
		"both":    {SnapshotsDir: "x", Snapshot: strings.NewReader(oneUserSnapshot)},
	} {
		if _, err := stave.Apply(context.Background(), cfg); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
