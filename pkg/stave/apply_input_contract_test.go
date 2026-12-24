package stave_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// snapshotWith wraps an assets array in an obs.v0.1 envelope.
func snapshotWith(assets string) string {
	return `{"schema_version":"obs.v0.1","captured_at":"2026-01-15T00:00:00Z","source":"local","assets":[` + assets + `]}`
}

func applyInMemory(t *testing.T, snapshot string) (*stave.Assessment, error) {
	t.Helper()
	return stave.Apply(context.Background(), stave.Config{
		Snapshot:        strings.NewReader(snapshot),
		EvalTime:        time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
		ControlIDPrefix: "CTL.IAM.ESCALATE.",
		SkipChains:      true,
	})
}

// The evaluate stage rejects input that breaks the contract instead of
// guessing what it meant.
func TestApply_RejectsContractViolations(t *testing.T) {
	cases := map[string]string{
		// encoding/json would keep the last value (false) and pass.
		"duplicate key": snapshotWith(`{"id":"arn:aws:iam::000000000000:user/dev","type":"aws_iam_user","vendor":"aws",
"properties":{"identity":{"kind":"user","escalation":{"create_policy_version":{"present":true,"present":false}}}}}`),
		// An empty export would otherwise report COMPLIANT.
		"no assets": snapshotWith(``),
		// Two different entries for one ID; an exact copy stays accepted.
		"duplicate asset id": snapshotWith(`{"id":"u","type":"aws_iam_user","vendor":"aws","properties":{"identity":{"kind":"user"}}},
{"id":"u","type":"aws_iam_user","vendor":"aws","properties":{"identity":{"kind":"role"}}}`),
	}
	for name, snap := range cases {
		if _, err := applyInMemory(t, snap); err == nil {
			t.Errorf("%s: Apply accepted it, want an input error", name)
		}
	}
}

// ApplyJSON returns out.v0.1 bytes, already checked against the output
// schema; a broken input is the producer's fault, not an output failure.
func TestApplyJSON_ReturnsValidatedOutput(t *testing.T) {
	cfg := stave.Config{
		Snapshot:        strings.NewReader(oneUserSnapshot),
		EvalTime:        time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
		ControlIDPrefix: "CTL.IAM.ESCALATE.",
		SkipChains:      true,
	}
	raw, err := stave.ApplyJSON(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ApplyJSON: %v", err)
	}
	var out struct {
		SchemaVersion string `json:"schema_version"`
		Kind          string `json:"kind"`
		Status        string `json:"status"`
		Findings      []struct {
			ControlID string `json:"control_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if out.SchemaVersion != "out.v0.1" || out.Kind != "ASSESSMENT" || out.Status != "NON_COMPLIANT" {
		t.Fatalf("got %s %s %s", out.SchemaVersion, out.Kind, out.Status)
	}
	if !slices.ContainsFunc(out.Findings, func(f struct {
		ControlID string `json:"control_id"`
	}) bool {
		return f.ControlID == "CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"
	}) {
		t.Error("CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001 missing from findings")
	}

	cfg.Snapshot = strings.NewReader(snapshotWith(``))
	_, err = stave.ApplyJSON(context.Background(), cfg)
	if err == nil || errors.Is(err, stave.ErrOutputContract) {
		t.Fatalf("empty input: want an input error, got %v", err)
	}
}
