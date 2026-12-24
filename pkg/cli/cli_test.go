package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/cli"
	"github.com/sufield/stave/pkg/stave"
)

// Persona tools must report errors with the same exit codes as `stave`.
func TestReportError_ExitCodesAndOutput(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		code     int
		wantText []string
		silent   bool
	}{
		{"nil", nil, cli.ExitSuccess, nil, true},
		{"violations sentinel is silent", fmt.Errorf("x: %w", cli.ErrViolationsFound), cli.ExitViolations, nil, true},
		{"indeterminate", cli.ErrIndeterminateOnly, cli.ExitIndeterminate, nil, true},
		{"user error", &cli.UserError{Err: errors.New("bad flag")}, cli.ExitInputError, []string{"Error: bad flag"}, false},
		{"fixable", &stave.FixableError{Err: errors.New("no file"), Fix: "Pass --in.", Reason: "Nothing to read."}, cli.ExitInputError,
			[]string{"Error: no file", "Fix: Pass --in.", "Why: Nothing to read."}, false},
		{"internal", errors.New("boom"), cli.ExitInternal, []string{"Error: boom"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if got := cli.ReportError(&buf, tc.err); got != tc.code {
				t.Errorf("exit = %d, want %d", got, tc.code)
			}
			if tc.silent && buf.Len() > 0 {
				t.Errorf("sentinel printed %q", buf.String())
			}
			for _, w := range tc.wantText {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("output %q missing %q", buf.String(), w)
				}
			}
		})
	}
}

// The file helpers keep Stave's guarantees for persona tools: size-limited
// reads, refusal to overwrite without opts.Overwrite, and WriteTo/stdout.
func TestFileHelpers(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/out.txt"

	if err := cli.SafeWriteFile(p, []byte("a"), cli.WriteOptions{Perm: 0o600}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SafeWriteFile(p, []byte("b"), cli.WriteOptions{Perm: 0o600}); err == nil {
		t.Error("SafeWriteFile overwrote without Overwrite")
	}
	if err := cli.SafeWriteFile(p, []byte("c"), cli.ConfigWriteOpts()); err != nil {
		t.Errorf("ConfigWriteOpts overwrite: %v", err)
	}
	if b, err := cli.ReadFileLimited(p); err != nil || string(b) != "c" {
		t.Errorf("ReadFileLimited = %q, %v", b, err)
	}
	if b, err := cli.ReadFileOrStdin("", strings.NewReader("in")); err != nil || string(b) != "in" {
		t.Errorf("ReadFileOrStdin(empty) = %q, %v", b, err)
	}
	if b, err := cli.LimitedReadAll(strings.NewReader("r"), "test"); err != nil || string(b) != "r" {
		t.Errorf("LimitedReadAll = %q, %v", b, err)
	}
	if got := cli.CleanUserPath("a/../b/"); got != "b" {
		t.Errorf("CleanUserPath = %q", got)
	}

	var stdout bytes.Buffer
	if err := cli.WriteTo(&stdout, "", func(w io.Writer) error { _, err := io.WriteString(w, "x"); return err }); err != nil || stdout.String() != "x" {
		t.Errorf("WriteTo(stdout) = %q, %v", stdout.String(), err)
	}
	out := dir + "/w.txt"
	if err := cli.WriteTo(&stdout, out, func(w io.Writer) error { _, err := io.WriteString(w, "y"); return err }); err != nil {
		t.Fatal(err)
	}
	if b, _ := cli.ReadFileLimited(out); string(b) != "y" {
		t.Errorf("WriteTo(file) wrote %q", b)
	}

	var warn bytes.Buffer
	cli.WriteWarnings(&warn, []string{"w1", "w2", "w3", "w4"})
	if !strings.Contains(warn.String(), "2 more warnings") {
		t.Errorf("WriteWarnings = %q", warn.String())
	}

	pw, closeFn := cli.NewPager(context.Background(), &warn, false)
	if pw != io.Writer(&warn) || closeFn() != nil {
		t.Error("NewPager(disabled) must return the writer unchanged")
	}
	if !strings.Contains(cli.OfflineHelpSuffix, "Offline") {
		t.Error("OfflineHelpSuffix")
	}
}

// Main exits the process, so it runs in a child process.
func TestMain_ExitsWithReportedCode(t *testing.T) {
	if os.Getenv("STAVE_CLI_MAIN_CHILD") == "1" {
		cli.Main(func(context.Context) error { return &cli.UserError{Err: errors.New("bad")} })
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMain_ExitsWithReportedCode$")
	cmd.Env = append(os.Environ(), "STAVE_CLI_MAIN_CHILD=1")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != cli.ExitInputError {
		t.Fatalf("child exit = %v, want %d; output %s", err, cli.ExitInputError, out)
	}
	if !strings.Contains(string(out), "Error: bad") {
		t.Errorf("child output = %s", out)
	}
}

func TestCheckFlagDirAndWriteJSON(t *testing.T) {
	dir := t.TempDir()
	if err := cli.CheckFlagDir("--controls", dir); err != nil {
		t.Errorf("existing dir: %v", err)
	}
	for _, p := range []string{dir + "/missing", dir + "/file"} {
		if p == dir+"/file" {
			if err := cli.SafeWriteFile(p, []byte("x"), cli.WriteOptions{Perm: 0o600}); err != nil {
				t.Fatal(err)
			}
		}
		err := cli.CheckFlagDir("--controls", p)
		if cli.ExitCode(err) != cli.ExitInputError || !strings.Contains(err.Error(), "--controls") {
			t.Errorf("CheckFlagDir(%s) = %v (exit %d), want an exit-2 error naming the flag", p, err, cli.ExitCode(err))
		}
	}
	var buf bytes.Buffer
	if err := cli.WriteJSON(&buf, map[string]string{"a": "<b>"}); err != nil || !strings.Contains(buf.String(), `"<b>"`) {
		t.Errorf("WriteJSON = %q, %v (want no HTML escaping)", buf.String(), err)
	}
}
