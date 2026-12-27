package stave_test

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

const publicBucket = "../../examples/public-bucket/observations"

// nearMissReport is the part of out.v0.1 that these tests read.
type nearMissReport struct {
	Findings []struct {
		ControlID      string `json:"control_id"`
		AssetID        string `json:"asset_id"`
		NearMissChains []struct {
			ChainID             string `json:"chain_id"`
			MissingControl      string `json:"missing_control"`
			MissingControlState string `json:"missing_control_state"`
		} `json:"near_miss_chains"`
	} `json:"findings"`
	Indeterminate []struct {
		ControlID string `json:"control_id"`
		AssetID   string `json:"asset_id"`
	} `json:"indeterminate"`
}

func applyReport(t *testing.T, dir string) nearMissReport {
	t.Helper()
	b, err := stave.ApplyJSON(context.Background(), stave.Config{
		SnapshotsDir: dir, EvalTime: time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	var r nearMissReport
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// A control that Stave could not judge must not be reported as a safeguard
// that holds: the chain it belongs to may already be complete.
func TestNearMiss_UndecidedControlIsNotHolding(t *testing.T) {
	r := applyReport(t, publicBucket)
	undecided := map[string]bool{}
	for _, f := range r.Indeterminate {
		undecided[f.AssetID+" "+f.ControlID] = true
	}
	checked := 0
	for _, f := range r.Findings {
		for _, nm := range f.NearMissChains {
			if !undecided[f.AssetID+" "+nm.MissingControl] {
				continue
			}
			checked++
			if nm.MissingControlState != "undecided" {
				t.Errorf("%s, chain %s: %s is indeterminate, but its state is %q, want undecided",
					f.ControlID, nm.ChainID, nm.MissingControl, nm.MissingControlState)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no near miss with an undecided control: the sample no longer tests this")
	}
}

// writeSnapshot saves one snapshot of S3 buckets, given as id -> storage JSON.
func writeSnapshot(t *testing.T, buckets map[string]string) string {
	t.Helper()
	var assets []string
	for id, storage := range buckets {
		assets = append(assets, `{"id":"`+id+`","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":`+storage+`}}`)
	}
	slices.Sort(assets)
	dir := t.TempDir()
	snap := `{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[` + strings.Join(assets, ",") + `]}`
	if err := os.WriteFile(filepath.Join(dir, "2026-01-02T000000Z.json"), []byte(snap), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Each finding gets the near misses of its own asset, once, with that
// asset's state: object lock is on for one bucket and unknown for the other.
func TestNearMiss_StateIsPerAsset(t *testing.T) {
	dir := writeSnapshot(t, map[string]string{
		"res:aws:s3:bucket:judged":  `{"kind":"bucket","tags":{"compliance":"sox"},"versioning":{"enabled":false},"object_lock":{"enabled":true}}`,
		"res:aws:s3:bucket:unknown": `{"kind":"bucket","tags":{"compliance":"sox"},"versioning":{"enabled":false}}`,
	})
	got := map[string][]string{}
	for _, f := range applyReport(t, dir).Findings {
		if f.ControlID != "CTL.S3.VERSION.001" {
			continue
		}
		for _, nm := range f.NearMissChains {
			if nm.ChainID == "s3_ransomware_resilience_path" && nm.MissingControl == "CTL.S3.LOCK.001" {
				got[f.AssetID] = append(got[f.AssetID], nm.MissingControlState)
			}
		}
	}
	for id, state := range map[string]string{"res:aws:s3:bucket:judged": "holding", "res:aws:s3:bucket:unknown": "undecided"} {
		if !slices.Equal(got[id], []string{state}) {
			t.Errorf("%s: CTL.S3.LOCK.001 states = %q, want exactly one: %q", id, got[id], state)
		}
	}
}

// A chain that fires on one bucket must not make the same finding on another
// bucket exploitable.
func TestChainMembership_StaysOnItsAsset(t *testing.T) {
	dir := writeSnapshot(t, map[string]string{
		"res:aws:s3:bucket:chained": `{"kind":"bucket","tags":{"data-classification":"pii"},"access":{"public_read":true},"encryption":{"at_rest_enabled":true}}`,
		"res:aws:s3:bucket:alone":   `{"kind":"bucket","access":{"public_read":true}}`,
	})
	a, err := stave.Apply(context.Background(), stave.Config{SnapshotsDir: dir, EvalTime: time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	inChain := map[string]bool{}
	for _, c := range a.ChainFindings {
		inChain[string(c.AssetID)] = true
	}
	if !inChain["res:aws:s3:bucket:chained"] || inChain["res:aws:s3:bucket:alone"] {
		t.Fatalf("chains fired on %v; this test needs one on chained and none on alone", inChain)
	}
	for _, f := range a.Findings {
		if f.AssetID == "res:aws:s3:bucket:alone" && (f.Exploitability == "exploitable" || len(f.ChainMembership) > 0) {
			t.Errorf("%s on alone is %q in %d chains, but no chain fired on it", f.ControlID, f.Exploitability, len(f.ChainMembership))
		}
		if f.AssetID == "res:aws:s3:bucket:chained" && f.ControlID == "CTL.S3.PUBLIC.001" && f.Exploitability != "exploitable" {
			t.Errorf("CTL.S3.PUBLIC.001 on chained is %q, want exploitable", f.Exploitability)
		}
	}
}

// Config.EvalTime documents that zero means the real current time, as in the
// CLI without --eval-time.
func TestApply_ZeroEvalTimeIsNow(t *testing.T) {
	a, err := stave.Apply(context.Background(), stave.Config{SnapshotsDir: publicBucket})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(a.Run.EvalTime); d < 0 || d > time.Hour {
		t.Errorf("Run.EvalTime = %s, want about now", a.Run.EvalTime)
	}
	if len(a.Findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range a.Findings {
		if want := time.Since(f.FirstUnsafeAt).Hours(); math.Abs(f.UnsafeDurationHours-want) > 1 {
			t.Errorf("%s: unsafe for %.0fh, want about %.0fh", f.ControlID, f.UnsafeDurationHours, want)
		}
	}
}
