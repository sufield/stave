package app

import (
	"context"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/predicate"

	"github.com/sufield/stave/internal/core/asset"

	appeval "github.com/sufield/stave/internal/app/eval"
	policy "github.com/sufield/stave/internal/core/controldef"
	clockadp "github.com/sufield/stave/internal/core/ports"
)

// BenchmarkEvaluateLargeSnapshot benchmarks evaluation against a large S3 snapshot set.
// This serves as a performance guardrail to ensure evaluation remains performant
// as the codebase evolves.
func BenchmarkEvaluateLargeSnapshot(b *testing.B) {
	// Create a synthetic large observation set for benchmarking
	resources := make([]asset.Asset, 100)
	for i := range 100 {
		resources[i] = asset.Asset{
			ID:     asset.ID("aws:s3:::mvp-bucket-" + string(rune('a'+i%26)) + string(rune('0'+i/26))),
			Type:   kernel.AssetType("storage_bucket"),
			Vendor: kernel.Vendor("aws"),
			Properties: map[string]any{
				"storage": map[string]any{
					"kind": "s3_bucket",
					"name": "mvp-bucket-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
				},
				"vendor": map[string]any{
					"aws": map[string]any{
						"s3": map[string]any{
							// Some buckets are public to exercise predicate matching.
							"policy_public_statements": func() any {
								if i%3 == 0 {
									return []any{}
								}
								return []any{"s3:GetObject"}
							}(),
						},
					},
				},
			},
		}
	}

	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshots := []asset.Snapshot{
		{
			SchemaVersion: "obs.v0.1",
			CapturedAt:    baseTime,
			Assets:        resources,
		},
		{
			SchemaVersion: "obs.v0.1",
			CapturedAt:    baseTime.Add(10 * 24 * time.Hour), // 10 days later
			Assets:        resources,
		},
	}

	controls := []policy.ControlDefinition{
		{
			DSLVersion:  "ctrl.v1",
			ID:          "CTL.S3.PUBLIC.001",
			Name:        "S3 Bucket Public Read",
			Description: "Buckets should not allow public read access",
			UnsafePredicate: policy.UnsafePredicate{
				All: []policy.PredicateRule{
					{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("s3_bucket")},
					{Field: predicate.NewFieldPath("properties.vendor.aws.s3.policy_public_statements"), Op: predicate.OpListEmpty, Value: policy.Bool(false)},
				},
			},
		},
	}

	clock := clockadp.FixedClock(baseTime.Add(11 * 24 * time.Hour))
	maxUnsafe := 168 * time.Hour // 7 days

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = appeval.EvaluateLoaded(context.Background(), appeval.EvaluationRequest{
			Controls:          controls,
			Snapshots:         snapshots,
			MaxUnsafeDuration: maxUnsafe,
			Clock:             clock,
		})
	}
}

// TestEvaluationPerformanceGuardrail is a non-flaky test that ensures evaluation
// of 100 assets completes within a reasonable time threshold.
// This is not a strict benchmark but a guardrail against performance regressions.
func TestEvaluationPerformanceGuardrail(t *testing.T) {
	// Create 100 assets similar to a real S3 observation snapshot
	resources := make([]asset.Asset, 100)
	for i := range 100 {
		resources[i] = asset.Asset{
			ID:     asset.ID("aws:s3:::mvp-rules-bucket-" + string(rune('a'+i%26)) + string(rune('0'+i/26))),
			Type:   kernel.AssetType("storage_bucket"),
			Vendor: kernel.Vendor("aws"),
			Properties: map[string]any{
				"storage": map[string]any{
					"kind": "s3_bucket",
					"name": "mvp-rules-bucket-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
				},
				"vendor": map[string]any{
					"aws": map[string]any{
						"s3": map[string]any{
							"policy_public_statements": []any{"s3:GetObject"},
						},
					},
				},
			},
		}
	}

	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshots := []asset.Snapshot{
		{
			SchemaVersion: "obs.v0.1",
			CapturedAt:    baseTime,
			Assets:        resources,
		},
		{
			SchemaVersion: "obs.v0.1",
			CapturedAt:    baseTime.Add(10 * 24 * time.Hour),
			Assets:        resources,
		},
	}

	controls := []policy.ControlDefinition{
		{
			DSLVersion:  "ctrl.v1",
			ID:          "CTL.S3.PUBLIC.001",
			Name:        "S3 Bucket Public Read",
			Description: "Test control",
			UnsafePredicate: policy.UnsafePredicate{
				All: []policy.PredicateRule{
					{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("s3_bucket")},
					{Field: predicate.NewFieldPath("properties.vendor.aws.s3.policy_public_statements"), Op: predicate.OpListEmpty, Value: policy.Bool(false)},
				},
			},
		},
	}

	clock := clockadp.FixedClock(baseTime.Add(11 * 24 * time.Hour))
	maxUnsafe := 168 * time.Hour

	// Run evaluation and measure time
	start := time.Now()
	_, _ = appeval.EvaluateLoaded(context.Background(), appeval.EvaluationRequest{
		Controls:          controls,
		Snapshots:         snapshots,
		MaxUnsafeDuration: maxUnsafe,
		Clock:             clock,
	})
	elapsed := time.Since(start)

	// Performance guardrail: evaluation of 100 assets should complete in under 1 second
	// This is a very loose bound to avoid flakiness while still catching major regressions
	maxAllowed := 1 * time.Second
	if elapsed > maxAllowed {
		t.Errorf("Evaluation took %v, exceeds guardrail of %v", elapsed, maxAllowed)
	}

	t.Logf("Evaluation of 100 resources completed in %v", elapsed)
}

// TestLargeSnapshotProcessing tests that we can load and process large snapshot inputs
// without memory issues or excessive time.
func TestLargeSnapshotProcessing(t *testing.T) {
	// This test uses in-memory data to avoid file system dependencies
	// The actual loading/parsing is tested via e2e tests.

	// Create 1000 assets to simulate a large S3 observation set.
	resources := make([]asset.Asset, 1000)
	for i := range 1000 {
		resources[i] = asset.Asset{
			ID:     asset.ID("aws:s3:::large-snapshot-" + string(rune('a'+i%26)) + string(rune('0'+(i/26)%10)) + string(rune('0'+(i/260)%10))),
			Type:   kernel.AssetType("storage_bucket"),
			Vendor: kernel.Vendor("aws"),
			Properties: map[string]any{
				"storage": map[string]any{
					"kind": "s3_bucket",
					"name": "large-snapshot-" + string(rune('a'+i%26)),
				},
			},
		}
	}

	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshot := asset.Snapshot{
		SchemaVersion: "obs.v0.1",
		CapturedAt:    baseTime,
		Assets:        resources,
	}

	// Verify we can create lifecycles for 1000 assets
	ctl := policy.ControlDefinition{
		DSLVersion:  "ctrl.v1",
		ID:          "CTL.TEST.001",
		Name:        "Test Control",
		Type:        policy.TypeUnsafeDuration,
		Description: "Always triggers for S3 buckets",
		UnsafePredicate: policy.UnsafePredicate{
			All: []policy.PredicateRule{
				{Field: predicate.NewFieldPath("properties.storage.kind"), Op: predicate.OpEq, Value: policy.Str("s3_bucket")},
			},
		},
	}
	_ = ctl.Prepare()
	controls := []policy.ControlDefinition{ctl}

	clock := clockadp.FixedClock(baseTime.Add(1 * time.Hour))
	maxUnsafe := 168 * time.Hour

	start := time.Now()
	result, err := appeval.EvaluateLoaded(context.Background(), appeval.EvaluationRequest{
		Controls:          controls,
		Snapshots:         []asset.Snapshot{snapshot},
		MaxUnsafeDuration: maxUnsafe,
		Clock:             clock,
	})
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	elapsed := time.Since(start)

	// Verify results
	evaluated := map[string]bool{}
	for i := range result.Checks {
		evaluated[string(result.Checks[i].AssetID)] = true
	}
	if len(evaluated) != 1000 {
		t.Errorf("Expected 1000 resources evaluated, got %d", len(evaluated))
	}

	// Performance guardrail: 1000 assets should complete in under 5 seconds
	maxAllowed := 5 * time.Second
	if elapsed > maxAllowed {
		t.Errorf("Large snapshot evaluation took %v, exceeds guardrail of %v", elapsed, maxAllowed)
	}

	t.Logf("Evaluation of 1000 resources completed in %v", elapsed)
}
