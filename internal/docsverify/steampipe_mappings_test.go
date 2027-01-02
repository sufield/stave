package docsverify

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The script that turns Steampipe rows into a snapshot finds every mapping in
// this repository. It once looked in a folder that had moved.
func TestTransformScriptFindsTheMappings(t *testing.T) {
	files, err := filepath.Glob("../contracts/steampipe/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no mappings: %v", err)
	}
	python := os.Getenv("PYTHON")
	if python == "" {
		python = "python3"
	}
	out, err := exec.CommandContext(t.Context(), python, "../../examples/agents/stave_transform.py", "--list-transforms").CombinedOutput()
	if _, notFound := exec.LookPath(python); notFound != nil || strings.Contains(string(out), "PyYAML is required") {
		t.Skip("needs python3 with PyYAML")
	}
	if got := len(strings.Fields(string(out))); err != nil || got != len(files) {
		t.Errorf("the script lists %d of %d mappings: %v\n%s", got, len(files), err, out)
	}
}
