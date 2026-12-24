package diff

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestArchitecture_FacadeOnly enforces the Phase-3 facade bar for
// `stave diff`: production code here may import only pkg/stave,
// cmd/cmdutil, stdlib, third-party CLI deps, and internal/cli/** and three
// utility packages. _test.go files are exempt.
//
// The before/after attestation pipeline (control + observation loading, the
// two directory evaluations, the comparison, and the JSON report render)
// moved into diffops.VerifyRemediation (pkg/stave/verify.go, over
// internal/app/attestation); the command keeps only flag wiring, directory
// validation, the per-stage progress hook, the output write, and the exit-3
// violation signal. See docs/architecture/overview.md 'Layer Rules'.
func TestArchitecture_FacadeOnly(t *testing.T) {
	exempt := []string{
		`"github.com/sufield/stave/internal/platform/fsutil"`,
		`"github.com/sufield/stave/internal/platform/metadata"`,
		`"github.com/sufield/stave/internal/util/jsonutil"`,
	}
	const internalPrefix = `"github.com/sufield/stave/internal/`
	// The CLI layer (internal/cli/**) is the shell's own code; cmd/ may use it.
	const cliPrefix = `"github.com/sufield/stave/internal/cli/`

	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}

	var offenders []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(".", e.Name())
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, imp := range f.Imports {
			if !strings.HasPrefix(imp.Path.Value, internalPrefix) {
				continue
			}
			if strings.HasPrefix(imp.Path.Value, cliPrefix) {
				continue
			}
			if slices.Contains(exempt, imp.Path.Value) {
				continue
			}
			offenders = append(offenders, path+": "+imp.Path.Value)
		}
	}

	if len(offenders) > 0 {
		t.Errorf("cmd/apply/verify/ production code may import only pkg/stave, cmd/cmdutil, internal/cli, stdlib, and the three\n"+
			"exempt CLI helpers (see docs/architecture/overview.md 'Layer Rules').\n"+
			"Forbidden internal imports:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}
