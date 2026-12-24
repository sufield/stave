package privesc_test

import (
	"os/exec"
	"strings"
	"testing"
)

// The transform lives in its own module, github.com/sufield/transform
// (~/work/transform, its own repo), which tests its own imports.

// The example shows what an outside user can do: only pkg/stave, never
// Stave's internal packages.
func TestNoStaveInternalImports(t *testing.T) {
	out := goList(t, "-f", "{{.ImportPath}}: {{join .Imports \" \"}} {{join .TestImports \" \"}}", "./...")
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "github.com/sufield/stave/internal") {
			t.Errorf("imports Stave internals: %s", line)
		}
	}
}

func goList(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("go", append([]string{"list"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	return string(out)
}
