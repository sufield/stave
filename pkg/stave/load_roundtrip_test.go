package stave_test

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// What Apply reports is still there after saving and loading it, and a field that
// the file doesn't hold is named in NotSaved, so that nobody reads it as "none".
func TestLoadAssessment_RoundTrip(t *testing.T) {
	neverSaved := []string{"Coverage", "SilentRiskControls", "UndecidedMarkers"}
	// Unsafe since January 9, undecided, a marker, an asset that no control
	// evaluates, a wrong kind, and controls that didn't run.
	const assets = `{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":true},"tags":{"data-classification":"phi"}}}},
{"id":"arn:aws:iam::000000000000:user/dev","type":"aws_iam_user","vendor":"aws","properties":{"identity":{"kind":"user","escalation":{"create_policy_version":{"present":true}}}}},
{"id":"arn:aws:iam::000000000000:role/prod","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role","tags":{"environment":"production"}}}},
{"id":"arn:aws:iam::000000000000:role/odd","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"iam_role"}}},
{"id":"thing","type":"aws_unknown_thing","vendor":"aws","properties":{"x":1}}`
	dir := t.TempDir()
	for _, day := range []string{"2026-01-09", "2026-01-10"} {
		writeTestFile(t, filepath.Join(dir, day+".json"), `{"schema_version":"obs.v0.1","captured_at":"`+day+`T00:00:00Z","assets":[`+assets+`]}`)
	}
	soon := t.TempDir()
	writeTestFile(t, filepath.Join(soon, "CTL.TEST.SOON.001.yaml"), soonControl)
	full := stave.Config{SnapshotsDir: dir, EvalTime: frozenNow, ControlSources: []string{stave.Builtin, soon}}
	empty := stave.Config{
		SnapshotsDir: dir, EvalTime: frozenNow, ControlIDPrefix: "CTL.IAM.", SkipChains: true,
		ExemptionRules: &stave.ExemptionConfig{Assets: []stave.ExemptionRule{{Pattern: "*", Reason: "all"}}},
	}

	load := func(raw []byte) *stave.Assessment {
		t.Helper()
		file := filepath.Join(t.TempDir(), "out.json")
		writeTestFile(t, file, string(raw))
		a, err := stave.LoadAssessment(t.Context(), file)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for name, cfg := range map[string]stave.Config{"full": full, "empty": empty} {
		fresh, err := stave.Apply(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := stave.ApplyJSON(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		saved := load(raw)
		if name == "full" && (len(fresh.WithinLimit) == 0 || len(fresh.UndecidedMarkers) == 0 || len(fresh.UnlistedKinds) == 0 ||
			len(fresh.Indeterminate) == 0 || len(fresh.MarkerFindings) == 0 || len(fresh.UnevaluatedAssets) == 0) {
			t.Fatalf("the test needs every kind of result, got %d within the limit, %d undecided markers, %d kinds, %d undecided, %d markers, %d not evaluated",
				len(fresh.WithinLimit), len(fresh.UndecidedMarkers), len(fresh.UnlistedKinds), len(fresh.Indeterminate), len(fresh.MarkerFindings), len(fresh.UnevaluatedAssets))
		}
		if len(fresh.NotSaved) != 0 || !slices.Equal(saved.NotSaved, neverSaved) {
			t.Errorf("%s: NotSaved is %v, and %v after loading, want none and %v", name, fresh.NotSaved, saved.NotSaved, neverSaved)
		}
		compareSaved(t, name, fresh, saved, neverSaved)
	}

	// A file of an older version, or one that a tool shortened, lacks some keys.
	var doc map[string]any
	raw, err := stave.ApplyJSON(t.Context(), full)
	if err != nil {
		t.Fatal(err)
	}
	for key, field := range map[string]string{
		"scope": "Scope", "risk_signals": "WithinLimit", "indeterminate": "Indeterminate", "marker_findings": "MarkerFindings",
		"unevaluated_assets": "UnevaluatedAssets", "unlisted_kinds": "UnlistedKinds", "unread_policies": "UnreadPolicies",
		"unchecked_chains": "UncheckedChains", "chain_findings": "ChainFindings", "exempted_assets": "ExemptedAssets", "issues": "Issues",
	} {
		doc = nil
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if _, ok := doc[key]; !ok {
			t.Errorf("the saved report has no %s", key)
		}
		delete(doc, key)
		short, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if a := load(short); !slices.Contains(a.NotSaved, field) {
			t.Errorf("without %s: NotSaved is %v, want it to name %s", key, a.NotSaved, field)
		}
	}
}

// compareSaved compares every field of the two assessments but those of
// neverSaved. Of a finding, it compares what a report holds for all kinds of them.
func compareSaved(t *testing.T, name string, fresh, saved *stave.Assessment, neverSaved []string) {
	t.Helper()
	type key struct{ control, name, asset, assetType, severity string }
	keys := func(fs []stave.Finding) []key {
		out := []key{}
		for i := range fs {
			f := &fs[i]
			out = append(out, key{string(f.ControlID), f.ControlName, string(f.AssetID), string(f.AssetType), strings.ToLower(string(f.Severity))})
		}
		return out
	}
	want, have := reflect.ValueOf(*fresh), reflect.ValueOf(*saved)
	for i := range want.NumField() {
		field := want.Type().Field(i).Name
		if field == "NotSaved" || slices.Contains(neverSaved, field) {
			continue
		}
		w, h := want.Field(i).Interface(), have.Field(i).Interface()
		switch list := w.(type) {
		case []stave.ThresholdItem:
			for i := range list {
				list[i].LastSeenUnsafe = time.Time{} // a report doesn't hold it
			}
		case []stave.Finding:
			w, h = keys(list), keys(h.([]stave.Finding))
		case []stave.ChainFinding: // their details are in chain_findings; the IDs show that they are all there
			ids := func(cs []stave.ChainFinding) (out []string) {
				for i := range cs {
					out = append(out, string(cs[i].ChainID)+string(cs[i].AssetID))
				}
				return out
			}
			w, h = ids(list), ids(h.([]stave.ChainFinding))
		}
		before, err := json.Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		after, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Errorf("%s: Assessment.%s changed by saving and loading:\n%s\n%s", name, field, before, after)
		}
	}
}
