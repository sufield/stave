package stave_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// soonControl reports a public bucket after 30 days.
const soonControl = `dsl_version: ctrl.v1
id: CTL.TEST.SOON.001
name: Public for 30 days
description: Test control.
domain: exposure
severity: high
classification: aggregate_check
type: unsafe_duration
applicable_asset_types: [aws_s3_bucket]
params:
  max_unsafe_duration: "30d"
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`

// A result without findings can still hide something. Each of these says so.
func TestApply_NamesWhatIsNotSettled(t *testing.T) {
	const snapshot = `{"schema_version":"obs.v0.1","captured_at":"2026-01-10T00:00:00Z","assets":[
{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":true}}}},
{"id":"r","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"iam_role"}}}]}`
	soon := t.TempDir() // most built-in controls report at once; this one waits 30 days
	writeTestFile(t, filepath.Join(soon, "CTL.TEST.SOON.001.yaml"), soonControl)
	apply := func(prefix string) *stave.Assessment {
		a, err := stave.Apply(t.Context(), stave.Config{
			Snapshot: strings.NewReader(snapshot), EvalTime: frozenNow, ControlIDPrefix: prefix,
			ControlSources: []string{stave.Builtin, soon},
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := apply("")
	if len(a.WithinLimit) != 1 || a.WithinLimit[0].ControlID != "CTL.TEST.SOON.001" || !a.WithinLimit[0].DueAt.After(frozenNow) {
		t.Errorf("WithinLimit is %+v, want the public bucket", a.WithinLimit)
	}
	if !slices.ContainsFunc(a.UndecidedMarkers, func(f stave.Finding) bool { return f.ControlID == "CTL.S3.MARKER.PHI.001" && f.AssetID == "b" }) {
		t.Errorf("UndecidedMarkers has %d entries, want the PHI marker of a bucket without tags", len(a.UndecidedMarkers))
	}
	if len(a.UnlistedKinds) != 1 || a.UnlistedKinds[0].AssetID != "r" || a.UnlistedKinds[0].Value != "iam_role" {
		t.Errorf("UnlistedKinds is %+v, want role r", a.UnlistedKinds)
	}
	if a.Scope != nil {
		t.Errorf("Scope is %+v, want nil: every control ran", a.Scope)
	}

	a = apply("CTL.IAM.ESCALATE.")
	if a.Scope == nil || a.Scope.ControlsNotRun == 0 || a.Scope.ControlIDPrefix != "CTL.IAM.ESCALATE." {
		t.Errorf("Scope is %+v, want the controls that the prefix left out", a.Scope)
	}
	if a.WithinLimit == nil || a.UndecidedMarkers == nil {
		t.Error("nothing within its limit: want empty lists, not nil")
	}
}
