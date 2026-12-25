package diagnose

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/cli/ui"
)

func explainRoot() *cobra.Command {
	root := &cobra.Command{Use: "stave", SilenceErrors: true, SilenceUsage: true}
	for _, name := range []string{"quiet", "sanitize", "force"} {
		root.PersistentFlags().Bool(name, false, "")
	}
	root.PersistentFlags().String("path-mode", "base", "")
	root.PersistentFlags().String("log-file", "", "")
	root.PersistentFlags().CountP("verbose", "v", "")
	root.AddCommand(NewControlCmd())
	return root
}

func runExplain(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := explainRoot()
	buf := new(bytes.Buffer)
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs(append([]string{"control"}, args...))
	err := root.Execute()
	return buf.String(), err
}

func TestExplainCommandWithControlsDir(t *testing.T) {
	ctlDir := t.TempDir()
	ctl := `dsl_version: ctrl.v1
id: CTL.S3.PUBLIC.001
name: Bucket must not be public
description: Detect public read/list exposure.
classification: state_assertion
type: unsafe_state
params: {}
unsafe_predicate:
  any:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`
	if err := os.WriteFile(filepath.Join(ctlDir, "CTL.S3.PUBLIC.001.yaml"), []byte(ctl), 0o644); err != nil {
		t.Fatalf("write control: %v", err)
	}
	out, err := runExplain(t, "CTL.S3.PUBLIC.001", "--controls", ctlDir)
	if err != nil {
		t.Fatalf("explain failed: %v", err)
	}
	if !strings.Contains(out, "Matched fields:") {
		t.Fatalf("expected explain output, got: %s", out)
	}
}

// Without --controls, explain reads the built-in catalog instead of
// failing on the current directory.
func TestExplainCommandDefaultsToBuiltinCatalog(t *testing.T) {
	t.Chdir(t.TempDir())
	out, err := runExplain(t, "CTL.S3.PUBLIC.001")
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	if !strings.Contains(out, "CTL.S3.PUBLIC.001") {
		t.Fatalf("built-in control missing from output: %s", out)
	}
}

// A --controls path that is not a directory is a user input error
// (exit 2) that names the flag.
func TestExplainCommandMissingDirIsInputError(t *testing.T) {
	_, err := runExplain(t, "CTL.S3.PUBLIC.001", "--controls", filepath.Join(t.TempDir(), "nope"))
	if err == nil || !strings.Contains(err.Error(), "--controls") {
		t.Fatalf("want an error naming --controls, got %v", err)
	}
	if code := ui.ExitCode(err); code != ui.ExitInputError {
		t.Fatalf("exit code %d, want %d", code, ui.ExitInputError)
	}
}

// builtin plus a folder: the folder's control is found next to the
// built-in ones.
func TestExplainCommandBuiltinAndDir(t *testing.T) {
	ctlDir := t.TempDir()
	ctl := `dsl_version: ctrl.v1
id: CTL.ACME.S3.PUBLIC.001
name: Bucket must not be public
description: Detect public read exposure.
classification: state_assertion
type: unsafe_state
params: {}
unsafe_predicate:
  any:
    - field: properties.storage.access.public_read
      op: eq
      value: true
`
	if err := os.WriteFile(filepath.Join(ctlDir, "c.yaml"), []byte(ctl), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CTL.ACME.S3.PUBLIC.001", "CTL.S3.PUBLIC.001"} {
		if out, err := runExplain(t, id, "--controls", "builtin,"+ctlDir); err != nil || !strings.Contains(out, id) {
			t.Errorf("%s: err %v, output %s", id, err, out)
		}
	}
}
