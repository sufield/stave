package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// docs/snapshots.md tells users to compare run.input_hashes with sha256sum, so
// the hashes must be the plain SHA-256 of each snapshot file.
func TestInputHashesAreTheFilesSHA256(t *testing.T) {
	const dir = "../../examples/public-bucket/observations"
	out, _ := runStaveIn(t, ".", "apply", "-o", dir, "--eval-time", "2026-01-20T00:00:00Z", "--format", "json")
	var report struct {
		Run struct {
			InputHashes struct {
				Files map[string]string `json:"files"`
			} `json:"input_hashes"`
		} `json:"run"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 || len(files) != len(report.Run.InputHashes.Files) {
		t.Fatalf("%d files (%v), %d hashes", len(files), err, len(report.Run.InputHashes.Files))
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got := report.Run.InputHashes.Files[filepath.Base(f)]; got != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: hash %q is not the file's SHA-256", f, got)
		}
	}
}

func TestIntegrityFlagsAreGone(t *testing.T) {
	for _, flag := range []string{"--integrity-manifest", "--integrity-public-key"} {
		if code, out := staveOut(t, ".", nil, "apply", flag, "x"); code != 2 || !strings.Contains(out, "unknown flag") {
			t.Errorf("%s: exit %d, output %q", flag, code, out)
		}
	}
}

// Runs the jq and shasum lines of docs/snapshots.md: they pass on the files of
// the report and fail once a file has changed.
func TestInputHashesExample(t *testing.T) {
	for _, tool := range []string{"bash", "jq", "shasum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	doc := readFile(t, "../../docs/snapshots.md")
	_, block, found := strings.Cut(doc, "> report.json\n")
	script, _, closed := strings.Cut(block, "```")
	if !found || !closed {
		t.Fatal("docs/snapshots.md has no input_hashes example")
	}

	dir := t.TempDir()
	obs := filepath.Join(dir, "observations")
	if err := os.CopyFS(obs, os.DirFS("../../examples/public-bucket/observations")); err != nil {
		t.Fatal(err)
	}
	out, _ := runStaveIn(t, dir, "apply", "--observations", "observations", "--format", "json")
	writeFile(t, filepath.Join(dir, "report.json"), out)
	run := func() (string, error) {
		c := exec.CommandContext(t.Context(), "bash", "-c", script)
		c.Dir = dir
		text, err := c.CombinedOutput()
		return string(text), err
	}
	if text, err := run(); err != nil || !strings.Contains(text, ": OK") {
		t.Fatalf("unchanged files: %v\n%s", err, text)
	}
	files, err := filepath.Glob(filepath.Join(obs, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, files[0], []byte("{}"))
	if text, err := run(); err == nil || !strings.Contains(text, ": FAILED") {
		t.Fatalf("a changed file passes: %v\n%s", err, text)
	}
}
