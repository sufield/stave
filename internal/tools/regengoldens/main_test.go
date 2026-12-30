package main

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIsRunnableFixture(t *testing.T) {
	t.Run("command.txt", func(t *testing.T) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "command.txt"), []byte("apply"), 0o644)
		if !isRunnableFixture(dir) {
			t.Fatal("fixture with command.txt should be runnable")
		}
	})
	t.Run("default-apply", func(t *testing.T) {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "controls"), 0o755)
		os.MkdirAll(filepath.Join(dir, "observations"), 0o755)
		if !isRunnableFixture(dir) {
			t.Fatal("fixture with controls/+observations/ should be runnable")
		}
	})
	t.Run("controls.txt", func(t *testing.T) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "controls.txt"), []byte("CTL.S3.PUBLIC.001\n"), 0o644)
		os.MkdirAll(filepath.Join(dir, "observations"), 0o755)
		if !isRunnableFixture(dir) {
			t.Fatal("fixture with controls.txt+observations/ should be runnable")
		}
		if _, ok := fixtureDomains(dir)["s3"]; !ok {
			t.Fatal("controls.txt should give the fixture its domain")
		}
	})
	t.Run("empty", func(t *testing.T) {
		dir := t.TempDir()
		if isRunnableFixture(dir) {
			t.Fatal("empty dir should not be runnable")
		}
	})
	t.Run("observations-only", func(t *testing.T) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "observations.json"), []byte("{}"), 0o644)
		if isRunnableFixture(dir) {
			t.Fatal("observations.json without golden.json should not be runnable")
		}
	})
}

func TestStripVolatile_EvalTime(t *testing.T) {
	old := map[string]any{
		"run": map[string]any{
			"eval_time":          "2026-01-11T00:00:00Z",
			"tool_version":       "edge",
			"policy_fingerprint": "abc123",
			"sla_threshold":      "7d",
		},
		"summary": map[string]any{"violations": float64(1)},
	}
	new := map[string]any{
		"run": map[string]any{
			"eval_time":          "2026-07-07T14:30:00Z",
			"tool_version":       "v1.0.0",
			"policy_fingerprint": "def456",
			"sla_threshold":      "7d",
		},
		"summary": map[string]any{"violations": float64(1)},
	}
	stripVolatile(old)
	stripVolatile(new)

	paths := diffPaths(old, new, "")
	for _, p := range paths {
		if p == "run.eval_time" {
			t.Errorf("run.eval_time should be stripped as volatile, but appeared in diff paths: %v", paths)
		}
	}
	if len(paths) != 0 {
		t.Errorf("expected no diff paths after stripping volatile fields, got: %v", paths)
	}
}

func TestDiffPaths_MarshalError(t *testing.T) {
	// Under the bug, both math.NaN() and math.Inf(1) fail to marshal,
	// resulting in aj=nil and bj=nil. bytes.Equal(nil, nil) evaluates
	// to true, so no diff is reported even though the values differ.
	got := diffPaths(math.NaN(), math.Inf(1), "testpath")
	want := []string{"testpath"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("diffPaths(NaN, Inf) = %v, want %v", got, want)
	}
}

// The SARIF driver version is the Stave version, which changes with every
// commit; e2e_test.go ignores it, so the classifier must too.
func TestClassifyDiff_SARIFDriverVersionIsClean(t *testing.T) {
	sarif := func(version string) []byte {
		return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"stave","version":"` +
			version + `"}},"results":[{"ruleId":"CTL.X.001"}]}]}`)
	}
	cat, detail := classifyDiff("expected.out.sarif", sarif("edge"), sarif("edge-20261217T133748Z-2b6c5d8"))
	if cat != catClean {
		t.Fatalf("driver version change: got %v (%s), want clean", cat, detail)
	}
	cat, _ = classifyDiff("expected.out.sarif", sarif("edge"), []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"stave","version":"edge"}},"results":[{"ruleId":"CTL.Y.001"}]}]}`))
	if cat == catClean {
		t.Fatal("a changed result must not be classified clean")
	}
}

// A changed list length is a behavioral diff, and the recount names only
// the lists the fixture already tracks.
func TestListLengthsGolden(t *testing.T) {
	old := []byte("{\n  \"indeterminate\": 116\n}\n")
	stdout := []byte(`{"indeterminate":[1,2,3],"unevaluated_assets":[1]}`)
	got, err := deriveListLengths(old, stdout)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\n  \"indeterminate\": 3\n}\n" {
		t.Fatalf("recount = %q", got)
	}
	if cat, _ := classifyDiff("expected.list_lengths.json", old, got); cat != catBehavioral {
		t.Fatalf("category = %v, want BEHAVIORAL", cat)
	}
	if cat, _ := classifyDiff("expected.list_lengths.json", got, got); cat != catClean {
		t.Fatalf("unchanged lengths must be CLEAN, got %v", cat)
	}
}

func TestClassifyChangedPaths_Pack(t *testing.T) {
	const pack = packDir + "s3.yaml"
	if _, err := os.Stat("../../../" + pack); err != nil {
		t.Fatalf("no pack at the path the tool looks for: %v", err)
	}
	domains, outOfScope := classifyChangedPaths("stave/"+pack+"\n", "stave/")
	if _, ok := domains["s3"]; !ok || len(outOfScope) != 0 {
		t.Errorf("domains %v, out of scope %v; want s3 and nothing", domains, outOfScope)
	}
}
