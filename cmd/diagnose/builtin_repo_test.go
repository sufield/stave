package diagnose

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/compose"
	"github.com/sufield/stave/pkg/stave"
)

func explainRoot() *cobra.Command {
	root := &cobra.Command{Use: "stave", SilenceErrors: true, SilenceUsage: true}
	for _, name := range []string{"quiet", "sanitize", "force"} {
		root.PersistentFlags().Bool(name, false, "")
	}
	root.PersistentFlags().String("path-mode", "base", "")
	root.PersistentFlags().String("log-file", "", "")
	root.PersistentFlags().CountP("verbose", "v", "")
	root.AddCommand(NewControlCmd(BuiltinWhenNoDir(compose.DefaultFactories().NewCtlRepo)))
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

// A --controls path that is not a directory is a user input error that
// names the fix.
func TestExplainCommandMissingDirIsFixable(t *testing.T) {
	_, err := runExplain(t, "CTL.S3.PUBLIC.001", "--controls", filepath.Join(t.TempDir(), "nope"))
	var fixable *stave.FixableError
	if !errors.As(err, &fixable) {
		t.Fatalf("want FixableError, got %v", err)
	}
	if !strings.Contains(fixable.Fix, "leave --controls out") {
		t.Fatalf("fix does not name the remedy: %q", fixable.Fix)
	}
}
