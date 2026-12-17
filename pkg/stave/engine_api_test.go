package stave_test

import (
	"context"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func TestEngineAPI_CompileAndEvaluate(t *testing.T) {
	compiler, err := stave.NewCELCompiler()
	if err != nil {
		t.Fatalf("NewCELCompiler: %v", err)
	}
	pred := stave.UnsafePredicate{All: []stave.PredicateRule{{
		Field: stave.NewFieldPath("properties.storage.access.public_read"),
		Op:    stave.OpEq,
		Value: stave.BoolOperand(true),
	}}}
	cp, err := compiler.Compile(pred)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	bucket := func(public bool) stave.Asset {
		return stave.Asset{
			ID:   "aws:s3:::demo",
			Type: stave.AssetType("aws_s3_bucket"),
			Properties: map[string]any{"storage": map[string]any{
				"access": map[string]any{"public_read": public},
			}},
		}
	}
	for _, tc := range []struct {
		public, want bool
	}{{true, true}, {false, false}} {
		got, err := stave.EvaluateCEL(cp, bucket(tc.public), nil, nil)
		if err != nil {
			t.Fatalf("EvaluateCEL(public=%v): %v", tc.public, err)
		}
		if got != tc.want {
			t.Errorf("EvaluateCEL(public=%v) = %v, want %v", tc.public, got, tc.want)
		}
	}
}

func TestEngineAPI_StringOperand(t *testing.T) {
	if got := stave.StringOperand("tls").Raw(); got != "tls" {
		t.Fatalf("StringOperand raw = %v, want tls", got)
	}
}

func TestLoadControlsFromDirs(t *testing.T) {
	controls, err := stave.LoadControlsFromDirs(context.Background(), []string{"../../internal/controls/s3/access"})
	if err != nil {
		t.Fatalf("LoadControlsFromDirs: %v", err)
	}
	if len(controls) == 0 {
		t.Fatal("no controls loaded from internal/controls/s3/access")
	}
	if _, err := stave.LoadControlsFromDirs(context.Background(), []string{t.TempDir() + "/missing"}); err == nil {
		t.Fatal("want an error for a missing directory")
	}
}

func TestSMTHelpers(t *testing.T) {
	if got := stave.SMTQuote(`say "hi"`); got != `"say ""hi"""` {
		t.Errorf("SMTQuote = %s", got)
	}
	if got := stave.SMTSymbol("has_x"); got != "has_x" {
		t.Errorf("SMTSymbol(simple) = %s", got)
	}
	if got := stave.SMTSymbol("has x"); got != "|has x|" {
		t.Errorf("SMTSymbol(space) = %s", got)
	}
}
