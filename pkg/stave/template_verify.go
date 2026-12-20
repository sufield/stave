package stave

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/sufield/stave/pkg/stave/template"
)

// VerifyTemplate runs a template's fixture snapshot through the
// embedded catalog at the snapshot's capture time, keeps the findings
// whose control the template selects, and compares them with the
// fixture's expected findings using the template's match keys.
// fsys holds the template directories (e.g. [template.BuiltinFS]).
// Used by: stave-author.
func VerifyTemplate(ctx context.Context, t template.Template, fsys fs.FS) (template.VerifyResult, error) {
	name := t.Metadata.Name
	snapshot, err := fs.ReadFile(fsys, path.Join(name, t.Fixture.Snapshot))
	if err != nil {
		return template.VerifyResult{}, fmt.Errorf("read fixture snapshot: %w", err)
	}
	expected, err := template.LoadExpectedFindings(fsys, path.Join(name, t.Fixture.ExpectedFindings))
	if err != nil {
		return template.VerifyResult{}, fmt.Errorf("load expected findings: %w", err)
	}
	var head struct {
		CapturedAt time.Time `json:"captured_at"`
	}
	if jerr := json.Unmarshal(snapshot, &head); jerr != nil || head.CapturedAt.IsZero() {
		return template.VerifyResult{}, fmt.Errorf("fixture snapshot has no valid captured_at: %w", jerr)
	}

	dir, err := os.MkdirTemp("", "stave-template-verify-*")
	if err != nil {
		return template.VerifyResult{}, fmt.Errorf("temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	if werr := os.WriteFile(filepath.Join(dir, "snapshot.json"), snapshot, 0o600); werr != nil {
		return template.VerifyResult{}, fmt.Errorf("stage fixture snapshot: %w", werr)
	}

	a, err := Apply(ctx, Config{SnapshotsDir: dir, EvalTime: head.CapturedAt})
	if err != nil {
		return template.VerifyResult{}, fmt.Errorf("evaluate fixture: %w", err)
	}
	var actual []template.Finding
	for i := range a.Findings {
		f := &a.Findings[i]
		if selects(t.Controls, string(f.ControlID)) {
			actual = append(actual, template.Finding{ControlID: string(f.ControlID), ResourceID: string(f.AssetID)})
		}
	}
	return template.Verify(expected, actual, t.Fixture.MatchKeys), nil
}

// selects reports whether a template's include/exclude globs (path.Match
// syntax, e.g. "CTL.IAM.POLICY.*") select controlID. No includes means all.
func selects(sel template.Selection, controlID string) bool {
	match := func(patterns []string) bool {
		for _, p := range patterns {
			// "auto" selects every control: controls only apply to asset
			// types the snapshot has, so this is the snapshot's services.
			if p == "auto" {
				return true
			}
			if ok, _ := path.Match(p, controlID); ok {
				return true
			}
		}
		return false
	}
	return (len(sel.Include) == 0 || match(sel.Include)) && !match(sel.Exclude)
}
