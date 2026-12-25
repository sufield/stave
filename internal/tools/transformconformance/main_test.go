package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const snapshot = `{"schema_version":"obs.v0.1","assets":[{"id":"b","type":"aws_s3_bucket"},{"id":"a","type":"aws_s3_bucket"}]}`

// newCase writes one conformance case with a single expected file.
func newCase(t *testing.T, expected map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"raw", "expected"} {
		if err := os.MkdirAll(filepath.Join(root, "c1", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range expected {
		if err := os.WriteFile(filepath.Join(root, "c1", "expected", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// transform is a stand-in that copies expected/ to the output folder, then
// runs extra shell commands there ($2 is the output folder).
func transform(extra string) []string {
	return []string{"sh", "-c", `mkdir -p "$2" && cp "$1"/../expected/* "$2"/ && cd "$2" && ` + extra, "transform"}
}

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name     string
		extra    string
		wantCode int
		wantOut  string
	}{
		{"same files", "true", 0, "ok   c1"},
		{"asset and key order ignored", `printf '{"assets":[{"type":"aws_s3_bucket","id":"a"},{"id":"b","type":"aws_s3_bucket"}],"schema_version":"obs.v0.1"}' > s.json`, 0, "ok   c1"},
		{"extra file", "echo '{}' > extra.json", 1, "unexpected file extra.json"},
		{"missing file", "rm s.json", 1, "missing s.json"},
		{"invalid JSON", "echo '{' > s.json", 1, "s.json is not valid JSON"},
		{"trailing data", `printf '%s {}' "$(cat s.json)" > s.json`, 1, "trailing data"},
		{"value differs", `sed 's/"a"/"z"/' s.json > t && mv t s.json`, 1, "s.json differs"},
		{"transform fails", "exit 3", 1, "transform failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newCase(t, map[string]string{"s.json": snapshot})
			var out bytes.Buffer
			code, err := run(root, transform(tc.extra), &out)
			if err != nil {
				t.Fatal(err)
			}
			if code != tc.wantCode || !strings.Contains(out.String(), tc.wantOut) {
				t.Errorf("code %d, output:\n%s\nwant code %d and %q", code, out.String(), tc.wantCode, tc.wantOut)
			}
		})
	}
}

func TestRun_NothingToCheck(t *testing.T) {
	if code, err := run(t.TempDir(), transform("true"), &bytes.Buffer{}); code != 2 || err == nil {
		t.Errorf("no cases: code %d, err %v; want 2 and an error", code, err)
	}
	var out bytes.Buffer
	code, _ := run(newCase(t, nil), transform("true"), &out)
	if code != 1 || !strings.Contains(out.String(), "no expected files") {
		t.Errorf("empty expected/: code %d, output %q", code, out.String())
	}
}
