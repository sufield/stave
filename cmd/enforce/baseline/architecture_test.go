package baseline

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
// `stave ci baseline`: production code here may import only pkg/stave,
// cmd/cmdutil, stdlib, third-party CLI deps, and internal/cli/** and three
// utility packages. _test.go files are exempt.
//
// Both subcommands' port wiring + use-case calls moved into
// ciops.BaselineSave / BaselineCheck (pkg/stave/baseline.go); the command
// keeps only flag wiring, the output write, and the exit-3 new-findings
// signal. See docs/architecture/overview.md 'Layer Rules'.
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
		t.Errorf("cmd/enforce/baseline/ production code may import only pkg/stave, cmd/cmdutil, internal/cli, stdlib, and the three\n"+
			"exempt CLI helpers (see docs/architecture/overview.md 'Layer Rules').\n"+
			"Forbidden internal imports:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}
