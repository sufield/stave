package main

import (
	"bufio"
	"fmt"
	"go/build"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// All three programs run pipeline.Run and have no pipeline of their own: they
// import nothing else that could transform or judge a snapshot, and have no SQL.
func TestOnePipeline(t *testing.T) {
	const module = "github.com/sufield/stave/examples/apps/iam/"
	for _, dir := range []string{".", "verify", "lab/check"} {
		pkg, err := build.ImportDir(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		runs := 0
		for _, name := range pkg.GoFiles {
			src, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			runs += strings.Count(string(src), "pipeline.Run(")
		}
		if runs == 0 || !slices.Contains(pkg.Imports, module+"pipeline") {
			t.Errorf("%s does not call pipeline.Run", dir)
		}
		for _, path := range pkg.Imports {
			if strings.Contains(path, ".") && !slices.Contains([]string{module + "lab", module + "pipeline", module + "utils"}, path) {
				t.Errorf("%s imports %s: only pipeline/ may have a pipeline", dir, path)
			}
		}
		if len(pkg.EmbedPatterns) > 0 {
			t.Errorf("%s embeds %v: the SQL belongs in pipeline/", dir, pkg.EmbedPatterns)
		}
	}
}

// The first Ctrl-C says so and cancels the context, the second exits with 2.
func TestInterrupt(t *testing.T) {
	if os.Getenv("IAM_TEST_INTERRUPT") != "" { // the child: a program that never finishes cleaning up
		ctx := stopOnInterrupt()
		fmt.Fprintln(os.Stderr, "ready")
		<-ctx.Done()
		fmt.Fprintln(os.Stderr, "cleaning up")
		select {}
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInterrupt$", "-test.timeout=20s")
	cmd.Env = append(os.Environ(), "IAM_TEST_INTERRUPT=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for lines := bufio.NewScanner(stderr); lines.Scan(); {
		got.WriteString(lines.Text() + "\n")
		if lines.Text() == "ready" || lines.Text() == "cleaning up" {
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
		}
	}
	cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	stopping := strings.Index(got.String(), "Stopping. Removing the lab...\n")
	command := strings.Index(got.String(), "  make clean\n")
	if stopping < 0 || command < stopping {
		t.Errorf("got:\n%s", got.String())
	}
}

// The help and a wrong flag need no settings; everything else does.
func TestFlagsBeforeSettings(t *testing.T) {
	program := filepath.Join(t.TempDir(), "iam")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"-h"}, 0, "-lab"},
		{[]string{"extra"}, 2, "unexpected argument"},
		{nil, 2, "is not set"},
	} {
		cmd := exec.CommandContext(t.Context(), program, c.args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, _ := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); code != c.code || !strings.Contains(string(out), c.says) {
			t.Errorf("%q: exit %d, want %d and %q:\n%s", c.args, code, c.code, c.says, out)
		}
	}
}
