package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A role whose kind isn't in the list once passed every control that asks for
// a role. Now those controls are undecided, and apply and lint say which asset
// has the wrong kind and which one is expected.
func TestUnlistedKindIsNoPass(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	const id, control = "arn:aws:iam::111122223333:role/untagged", "CTL.IAM.ROLE.INTENTTAG.001"
	snapshot := func(typ, kind string) string {
		return `{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[{"id":"` + id +
			`","type":"` + typ + `","vendor":"aws","properties":{"identity":{"kind":` + kind + `,"tags":{}}}}]}`
	}
	run := func(typ, kind string, args ...string) (string, int) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a.json"), []byte(snapshot(typ, kind)))
		out, exit := runStave(t, append(args, "--observations", dir, "--max-unsafe", "0s", "--eval-time", "2026-01-10T00:00:00Z")...)
		return string(out), exit
	}
	type doc struct {
		Findings, Indeterminate []struct {
			ControlID     string   `json:"control_id"`
			MissingFields []string `json:"missing_fields"`
		}
		UnlistedKinds []struct {
			AssetID   string   `json:"asset_id"`
			AssetType string   `json:"asset_type"`
			Field     string   `json:"field"`
			Value     string   `json:"value"`
			Expected  []string `json:"expected"`
		} `json:"unlisted_kinds"`
	}
	apply := func(typ, kind string, extra ...string) doc {
		out, exit := run(typ, kind, append([]string{"apply", "--format", "json", "--include-atomic"}, extra...)...)
		var d doc
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatalf("exit %d: %v\n%s", exit, err, out)
		}
		return d
	}

	for _, kind := range []string{`"iam_role"`, `""`} {
		d := apply("aws_iam_role", kind)
		undecided := false
		for _, f := range d.Indeterminate {
			undecided = undecided || f.ControlID == control && slices.Contains(f.MissingFields, "identity.kind")
		}
		if !undecided {
			t.Errorf("kind %s: %s isn't undecided for identity.kind", kind, control)
		}
		if len(d.UnlistedKinds) != 1 || d.UnlistedKinds[0].AssetID != id || d.UnlistedKinds[0].AssetType != "aws_iam_role" ||
			d.UnlistedKinds[0].Field != "identity.kind" || d.UnlistedKinds[0].Value != strings.Trim(kind, `"`) || !slices.Equal(d.UnlistedKinds[0].Expected, []string{"role"}) {
			t.Errorf("kind %s: unlisted_kinds = %+v", kind, d.UnlistedKinds)
		}
	}
	if d := apply("aws_iam_role", `"iam_role"`, "--sanitize"); len(d.UnlistedKinds) != 1 || strings.Contains(d.UnlistedKinds[0].AssetID, "111122223333") {
		t.Errorf("--sanitize keeps the ID: %+v", d.UnlistedKinds)
	}

	// The right kind, no kind, and a type that isn't in the list work as before.
	if d := apply("aws_iam_role", `"role"`); len(d.UnlistedKinds) > 0 || !slices.ContainsFunc(d.Findings, func(f struct {
		ControlID     string   `json:"control_id"`
		MissingFields []string `json:"missing_fields"`
	}) bool {
		return f.ControlID == control
	}) {
		t.Errorf("kind role: want a finding for %s and no unlisted kinds: %+v", control, d.UnlistedKinds)
	}
	for _, tc := range [][2]string{{"aws_iam_role", "null"}, {"my_company_role", `"iam_role"`}} {
		if d := apply(tc[0], tc[1]); len(d.UnlistedKinds) > 0 {
			t.Errorf("%v: unlisted_kinds = %+v, want none", tc, d.UnlistedKinds)
		}
	}

	const line = `  aws_iam_role has identity.kind "iam_role", expected role: `
	for _, extra := range [][]string{nil, {"--verbose"}} {
		out, exit := run("aws_iam_role", `"iam_role"`, append([]string{"apply", "--format", "text"}, extra...)...)
		if exit != 5 || strings.Count(out, line) != 1 || !strings.Contains(out, "untagged") {
			t.Errorf("apply %v: exit %d, want 5 and %q:\n%s", extra, exit, line, out)
		}
	}
	out, exit := run("aws_iam_role", `"iam_role"`, "lint", "--all")
	if exit != 0 || strings.Count(out, "UNLISTED_ASSET_KIND") != 1 || !strings.Contains(out, id) || !strings.Contains(out, "Write role in identity.kind") {
		t.Errorf("lint: exit %d, want 0 and one UNLISTED_ASSET_KIND:\n%s", exit, out)
	}
}
