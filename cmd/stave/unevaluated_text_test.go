package main

import (
	"path/filepath"
	"strings"
	"testing"
)

const misspelledTypeSnapshot = `{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[
{"id":"public-bucket","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket","access":{"public_read":true}}}},
{"id":"arn:aws:rds:us-east-1:111122223333:db:prod","type":"aws_rds_db_instance","vendor":"aws",
 "properties":{"database":{"kind":"rds_instance","access":{"publicly_accessible":true}}}}]}`

// A run with violations must still say which assets no control evaluated.
func TestTextNamesUnevaluatedAssets(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.json"), []byte(misspelledTypeSnapshot))
	args := []string{"--observations", dir, "--max-unsafe", "1h", "--eval-time", "2026-01-10T00:00:00Z"}
	apply := func(extra ...string) string {
		t.Helper()
		out, exit := runStave(t, append(append([]string{"apply", "--format", "text"}, args...), extra...)...)
		if exit != 3 {
			t.Fatalf("exit %d, want 3:\n%s", exit, out)
		}
		return string(out)
	}
	const (
		section = "\nNot evaluated: 1 asset — safety not proven\n" +
			"--------------------------------------------------\n" +
			"  aws_rds_db_instance (1 asset): no control applies to this type. Controls for kind rds_instance apply to aws_rds_instance.\n"
		arn = "arn:aws:rds:us-east-1:111122223333:db:prod"
	)
	if out := apply(); !strings.Contains(out, section) || strings.Contains(out, arn) {
		t.Errorf("want the section without asset IDs:\n%s", out)
	}
	if out := apply("--verbose"); !strings.Contains(out, section+"    "+arn+"\n") {
		t.Errorf("--verbose: want the asset ID under its type:\n%s", out)
	}
	if out := apply("--verbose", "--sanitize"); !strings.Contains(out, section) || strings.Contains(out, "111122223333") {
		t.Errorf("--sanitize: want the section without the raw ID:\n%s", out)
	}

	for _, tc := range []struct {
		strict string
		exit   int
	}{{"--strict=false", 0}, {"--strict", 2}} {
		out, exit := runStave(t, append([]string{"lint", "--all", tc.strict}, args...)...)
		if exit != tc.exit || strings.Count(string(out), "UNKNOWN_ASSET_TYPE") != 1 || !strings.Contains(string(out), "Controls for kind rds_instance apply to aws_rds_instance.") {
			t.Errorf("lint %s: exit %d, want %d and one UNKNOWN_ASSET_TYPE:\n%s", tc.strict, exit, tc.exit, out)
		}
	}
}

// For a type that no control applies to, the hint comes from the asset's kind,
// and from the spelling of the type only when no control requires that kind.
func TestUnknownTypeHints(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary")
	}
	for _, tc := range []struct{ name, assetType, database, hint string }{
		{"kind of another type", "aws_rds_db_cluster", `"kind":"rds_cluster"`, "Controls for kind rds_cluster apply to aws_rds_cluster."},
		{"kind that no control knows", "aws_rds_global_cluster", `"kind":"rds_nonsense"`, ""},
		{"no kind, no similar type of the service", "aws_rds_global_cluster", `"name":"x"`, ""},
		{"no kind, misspelled type", "aws_rds_db_instance", `"name":"x"`, "Did you mean aws_rds_instance?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "a.json"), []byte(`{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed","assets":[{"id":"db","type":"`+
				tc.assetType+`","vendor":"aws","properties":{"database":{`+tc.database+`}}}]}`))
			args := []string{"--observations", dir, "--max-unsafe", "1h", "--eval-time", "2026-01-10T00:00:00Z"}
			want := "  " + tc.assetType + " (1 asset): no control applies to this type"
			fix := "  Fix: "
			if tc.hint != "" {
				want += ". " + tc.hint
				fix += tc.hint + " "
			}
			out, exit := runStave(t, append([]string{"apply", "--format", "text"}, args...)...)
			if exit != 5 || !strings.Contains(string(out), want+"\n") {
				t.Errorf("apply: exit %d, want 5 and %q:\n%s", exit, want, out)
			}
			out, exit = runStave(t, append([]string{"lint", "--all"}, args...)...)
			if exit != 0 || !strings.Contains(string(out), "UNKNOWN_ASSET_TYPE") || !strings.Contains(string(out), fix+"Correct the asset type") {
				t.Errorf("lint: exit %d, want 0 and %q:\n%s", exit, fix, out)
			}
		})
	}
}
