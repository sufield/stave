package docsverify

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Go program in write-a-control.md builds, and prints what the doc says
// with the control and the chain that the doc writes.
func TestWriteAControlGoProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "docs/how-to/write-a-control.md"))
	if err != nil {
		t.Fatal(err)
	}
	// block is the first code block of this language after the heading.
	block := func(heading, lang string) string {
		t.Helper()
		_, rest, found := strings.Cut(string(raw), "\n"+heading+"\n")
		_, rest, opened := strings.Cut(rest, "\n```"+lang+"\n")
		text, _, closed := strings.Cut(rest, "\n```\n")
		if !found || !opened || !closed {
			t.Fatalf("no %s block under %q", lang, heading)
		}
		return text + "\n"
	}

	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const section = "## Run it from Go"
	source := write("main.go", block(section, "go"))
	write("my-controls/public-read.yaml", block("## 1. Copy a similar control", "yaml"))
	write("my-chains/public.yaml", block(section, "yaml"))
	if err := os.CopyFS(filepath.Join(dir, "examples/public-bucket"), os.DirFS(filepath.Join(root, "examples/public-bucket"))); err != nil {
		t.Fatal(err)
	}

	program := filepath.Join(dir, "program")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", program, source)
	build.Dir = root // the module that has pkg/stave
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := exec.CommandContext(t.Context(), program)
	run.Dir = dir
	out, err := run.Output()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if want := block(section, "text"); string(out) != want {
		t.Errorf("the program prints\n%s\nthe doc says\n%s", out, want)
	}
}
