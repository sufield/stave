package stave_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

type catalogResult struct {
	Findings []struct {
		ControlID string `json:"control_id"`
		Severity  string `json:"control_severity"`
		AssetID   string `json:"asset_id"`
	} `json:"findings"`
	Indeterminate []struct {
		ControlID     string   `json:"control_id"`
		MissingFields []string `json:"missing_fields"`
	} `json:"indeterminate"`
	Chains []uncheckedChain `json:"chain_findings"`
}

// applyCatalog evaluates one snapshot of these assets with the whole catalog.
func applyCatalog(t *testing.T, assets string) catalogResult {
	t.Helper()
	t.Setenv("STAVE_DISABLE_ASSESSMENT_CACHE", "1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+assets+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := stave.ApplyJSON(t.Context(), stave.Config{
		SnapshotsDir: dir,
		ControlsDir:  "../../internal/controls",
		ChainsDir:    "../../internal/chains",
		EvalTime:     time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out catalogResult
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Without an RCP that denies external principals, the control's own finding is
// the whole result: no chain may add a claim about what such an RCP covers.
func TestNoRCPIsNotAChain(t *testing.T) {
	out := applyCatalog(t, `{"id":"o-1/rcp","type":"aws_organization","vendor":"aws","properties":{"organization":{"kind":"rcp_policy_set","rcp":{"denies_external_principal":false}}}}`)
	if len(out.Findings) != 1 || out.Findings[0].ControlID != "CTL.ORG.RCP.PRINCIPALORGID.001" {
		t.Errorf("findings %v, want only CTL.ORG.RCP.PRINCIPALORGID.001", out.Findings)
	}
	for _, c := range out.Chains {
		t.Errorf("chain %s fires (%s) on %v", c.Chain, c.Severity, c.ControlsFailing)
	}
}

// Whether Access Analyzer is on is a fact about the analyzer. One control
// checks it, and a value on a user or role is no finding.
func TestAccessAnalyzerIsCheckedOnTheAnalyzer(t *testing.T) {
	const id = "CTL.ACCESSANALYZER.ENABLED.001"
	analyzer := func(enabled string) string {
		return `{"id":"analyzer/a","type":"aws_accessanalyzer_analyzer","vendor":"aws","properties":{"detection":{"kind":"access_analyzer"` + enabled + `}}}`
	}
	out := applyCatalog(t, analyzer(`,"enabled":false`)+`,{"id":"user/a","type":"aws_iam_user","vendor":"aws","properties":{"identity":{"kind":"user"},"access_analyzer":{"enabled":false}}}`)
	if len(out.Findings) != 1 || out.Findings[0].ControlID != id || out.Findings[0].AssetID != "analyzer/a" || out.Findings[0].Severity != "high" {
		t.Errorf("not enabled: findings %v, want only %s, high, on analyzer/a", out.Findings, id)
	}
	if out = applyCatalog(t, analyzer(`,"enabled":true`)); len(out.Findings) != 0 {
		t.Errorf("enabled: findings %v, want none", out.Findings)
	}
	out = applyCatalog(t, analyzer(""))
	undecided := false
	for _, u := range out.Indeterminate {
		undecided = undecided || u.ControlID == id && slices.Contains(u.MissingFields, "detection.enabled")
	}
	if len(out.Findings) != 0 || !undecided {
		t.Errorf("not collected: findings %v, undecided %v; want no finding and undecided", out.Findings, undecided)
	}
}
