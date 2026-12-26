package eval

import (
	"context"
	"log/slog"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/predicate"
)

const acceptanceControl = "CTL.TEST.PUBLIC.001"

// acceptanceRun assesses the same two public buckets (asset-a, asset-b) at
// the same eval time; only what edit changes differs between runs.
type acceptanceRun struct {
	hits   hitCounterHandler
	hashes *evaluation.InputHashes
	params map[string]any
	assets []string
}

// isolateCache points the assessment cache at an empty folder.
// os.UserCacheDir reads HOME on macOS and XDG_CACHE_HOME on Linux.
func isolateCache(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("STAVE_DISABLE_ASSESSMENT_CACHE", "")
}

func newAcceptanceRun() *acceptanceRun {
	return &acceptanceRun{
		hashes: &evaluation.InputHashes{Overall: kernel.Digest(strings.Repeat("b", 64))},
		assets: []string{"asset-a", "asset-b"},
	}
}

func (r *acceptanceRun) assess(t *testing.T, edit func(*AssessmentConfig)) map[string]evaluation.Finding {
	t.Helper()
	now := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	ctl := policy.ControlDefinition{
		ID: acceptanceControl, Name: "Public resource", Type: policy.TypeUnsafeDuration,
		Params: policy.NewParams(r.params),
		UnsafePredicate: policy.UnsafePredicate{Any: []policy.PredicateRule{
			{Field: predicate.NewFieldPath("properties.public"), Op: predicate.OpEq, Value: policy.Bool(true)},
		}},
	}
	assets := make([]asset.Asset, 0, len(r.assets))
	for _, id := range r.assets {
		assets = append(assets, asset.Asset{ID: asset.ID(id), Type: "aws_s3_bucket", Vendor: "aws", Properties: map[string]any{"public": true}})
	}
	wf := &AuditWorkflow{
		ObservationRepo: evalObservationRepoStub{hashes: r.hashes, snapshots: []asset.Snapshot{
			{CapturedAt: now.Add(-2 * time.Hour), Assets: assets},
			{CapturedAt: now.Add(-1 * time.Hour), Assets: assets},
		}},
		PolicyRepo: evalControlRepoStub{controls: []policy.ControlDefinition{ctl}},
		Logger:     slog.New(&r.hits),
	}
	cfg := AssessmentConfig{
		SLAThreshold: 30 * time.Minute, Clock: ports.FixedClock(now),
		PredicateParser: noopPredicateParser, PredicateEval: mustPredicateEval(), BuildVersion: "test",
	}
	if edit != nil {
		edit(&cfg)
	}
	report, _, err := wf.PerformAssessment(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]evaluation.Finding{}
	for i := range report.Findings {
		out[string(report.Findings[i].AssetID)] = report.Findings[i]
	}
	if len(out) != len(r.assets) {
		t.Fatalf("got findings on %d assets, want %d", len(out), len(r.assets))
	}
	return out
}

// TestCache_AcceptanceChangeIsNotServedStale changes only the acceptance
// file between two cached runs. The second run must show the new file.
func TestCache_AcceptanceChangeIsNotServedStale(t *testing.T) {
	ack := func(assetID, reason, expires string) func(*AssessmentConfig) {
		return func(c *AssessmentConfig) {
			c.AcknowledgmentRules = policy.NewAcknowledgmentConfig([]policy.AcknowledgmentRule{{
				ControlID: acceptanceControl, AssetID: asset.ID(assetID),
				Rationale: reason, AcknowledgedBy: "ciso", ExpiryDate: expires,
			}})
		}
	}
	exception := func(assetID, reason, expires string) func(*AssessmentConfig) {
		return func(c *AssessmentConfig) {
			d, err := policy.ParseExpiryDate(expires)
			if err != nil {
				t.Fatal(err)
			}
			c.ExceptionRules = policy.NewExceptionConfig([]policy.ExceptionRule{{
				ControlID: acceptanceControl, AssetID: asset.ID(assetID), Reason: reason, Expires: d,
			}})
		}
	}
	for kind, accept := range map[string]func(assetID, reason, expires string) func(*AssessmentConfig){
		"acknowledgment": ack, "exception": exception,
	} {
		first := accept("asset-a", "old reason", "2026-12-31")
		for _, tc := range []struct {
			name         string
			second       func(*AssessmentConfig)
			wantA, wantB bool // suppressed
			reason       string
			expires      string
		}{
			{"accept B instead of A", accept("asset-b", "old reason", "2026-12-31"), false, true, "", ""},
			{"remove the only rule", nil, false, false, "", ""},
			{"change reason", accept("asset-a", "new reason", "2026-12-31"), true, false, "new reason", "2026-12-31"},
			{"change expiry", accept("asset-a", "old reason", "2027-06-30"), true, false, "old reason", "2027-06-30"},
			{"change expiry to the past", accept("asset-a", "old reason", "2026-01-01"), false, false, "", ""},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				isolateCache(t)
				run := newAcceptanceRun()
				if got := run.assess(t, first); got["asset-a"].Status != evaluation.FindingSuppressed {
					t.Fatalf("setup: first run must accept asset-a, got status %q", got["asset-a"].Status)
				}
				got := run.assess(t, tc.second)
				a, b := got["asset-a"], got["asset-b"]
				if a.IsSuppressed() != tc.wantA || b.IsSuppressed() != tc.wantB {
					t.Errorf("suppressed: asset-a=%v asset-b=%v, want %v %v", a.IsSuppressed(), b.IsSuppressed(), tc.wantA, tc.wantB)
				}
				if tc.reason != "" && a.Suppression != nil {
					if r := a.Suppression.Reason + a.Suppression.Rationale; r != tc.reason {
						t.Errorf("reason = %q, want %q", r, tc.reason)
					}
					if e := a.Suppression.Expires.String(); e != tc.expires {
						t.Errorf("expires = %q, want %q", e, tc.expires)
					}
				}
			})
		}
	}

	acks := []policy.AcknowledgmentRule{
		{ControlID: acceptanceControl, AssetID: "asset-a"},
		{ControlID: acceptanceControl, AssetID: "asset-b"},
	}
	exceptions := []policy.ExceptionRule{
		{ControlID: acceptanceControl, AssetID: "asset-a"},
		{ControlID: acceptanceControl, AssetID: "asset-b"},
	}
	for kind, keep := range map[string]func(n int) func(*AssessmentConfig){
		"acknowledgment": func(n int) func(*AssessmentConfig) {
			return func(c *AssessmentConfig) { c.AcknowledgmentRules = policy.NewAcknowledgmentConfig(acks[:n]) }
		},
		"exception": func(n int) func(*AssessmentConfig) {
			return func(c *AssessmentConfig) { c.ExceptionRules = policy.NewExceptionConfig(exceptions[:n]) }
		},
	} {
		t.Run(kind+"/remove one of two", func(t *testing.T) {
			isolateCache(t)
			run := newAcceptanceRun()
			run.assess(t, keep(2))
			got := run.assess(t, keep(1))
			a, b := got["asset-a"], got["asset-b"]
			if !a.IsSuppressed() || b.IsSuppressed() {
				t.Errorf("suppressed: asset-a=%v asset-b=%v, want true false", a.IsSuppressed(), b.IsSuppressed())
			}
		})
	}

	t.Run("same file still hits the cache", func(t *testing.T) {
		isolateCache(t)
		run := newAcceptanceRun()
		cold := run.assess(t, ack("asset-a", "reason", "2026-12-31"))
		warm := run.assess(t, ack("asset-a", "reason", "2026-12-31"))
		if run.hits.hits != 1 {
			t.Fatalf("cache hits = %d, want 1", run.hits.hits)
		}
		if a, b := cold["asset-a"].Suppression, warm["asset-a"].Suppression; !reflect.DeepEqual(a, b) {
			t.Errorf("cached suppression differs: cold %+v, warm %+v", a, b)
		}
	})
}

// TestCache_SkippedWhenKeyCannotBeBuilt: an input that cannot be put in the
// key must turn the cache off, not be left out of the key.
func TestCache_SkippedWhenKeyCannotBeBuilt(t *testing.T) {
	t.Run("control does not marshal", func(t *testing.T) {
		isolateCache(t)
		run := newAcceptanceRun()
		run.params = map[string]any{"base_impact": math.NaN()} // JSON has no NaN
		run.assess(t, nil)
		run.assess(t, nil)
		if run.hits.hits != 0 {
			t.Errorf("cache hits = %d, want 0", run.hits.hits)
		}
	})
	t.Run("no input hashes", func(t *testing.T) {
		isolateCache(t)
		run := newAcceptanceRun()
		run.hashes = nil
		run.assess(t, nil)
		run.assets = []string{"asset-c"}
		if _, ok := run.assess(t, nil)["asset-c"]; !ok {
			t.Error("second snapshot was served the first snapshot's report")
		}
	})
}
