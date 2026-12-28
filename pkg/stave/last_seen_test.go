package stave_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// TestApply_LastSeen: a finding and a chain say when their asset was last seen
// if its collector's newest file lacks it, and say nothing if it was seen.
func TestApply_LastSeen(t *testing.T) {
	chains := t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(chains, "public_read_path.yaml"), `id: public_read_path
description: Test.
controls: [CTL.S3.PUBLIC.001, CTL.S3.PUBLIC.002]
escalation_threshold: 1
compound_severity: critical
preconditions: [iam_credential_theft]
postconditions: [s3_data_access]
`)
	const open = `{"id":"x","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":true}}}}`
	seen := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, newest string
		want         time.Time
	}{
		{"seen", open, time.Time{}},
		{"not seen", `{"id":"y","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":false}}}}`, seen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for day, assets := range map[int]string{2: open, 5: tc.newest} {
				write(filepath.Join(dir, fmt.Sprintf("%d.json", day)), fmt.Sprintf(
					`{"schema_version":"obs.v0.1","captured_at":"2026-01-%02dT00:00:00Z","source":"deployed","assets":[%s]}`, day, assets))
			}
			a, err := stave.Apply(context.Background(), stave.Config{
				SnapshotsDir: dir,
				ControlsDir:  "../../testdata/e2e/e2e-h1-shopify-1021906/controls",
				ChainsDir:    chains,
				EvalTime:     time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC),
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(a.Findings) == 0 || len(a.ChainFindings) != 1 {
				t.Fatalf("%d findings, %d chains; want some and 1", len(a.Findings), len(a.ChainFindings))
			}
			for i := range a.Findings {
				if got := a.Findings[i].AssetLastSeenAt; a.Findings[i].AssetID == "x" && !got.Equal(tc.want) {
					t.Errorf("finding last seen %v, want %v", got, tc.want)
				}
			}
			unseen := a.ChainFindings[0].UnseenAssets
			if tc.want.IsZero() {
				if len(unseen) != 0 {
					t.Errorf("chain has unseen assets %v, want none", unseen)
				}
				return
			}
			if len(unseen) != 1 || unseen[0].AssetID != "x" || !unseen[0].LastSeenAt.Equal(tc.want) {
				t.Errorf("chain has unseen assets %v, want x at %v", unseen, tc.want)
			}
		})
	}
}
