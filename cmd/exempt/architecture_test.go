package exempt

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestArchitecture_FacadeOnly enforces the Phase-3 facade bar for the
// `stave exempt` command group: production code here may import only
// pkg/stave, cmd/cmdutil, the CLI layer (internal/cli/**), stdlib,
// third-party CLI deps, and three utility packages. _test.go files are exempt.
//
// All ten subcommands' load → mutate/compute → render logic (the
// acceptance-file CRUD, the OSCAL POA&M builder, and the exemption-suggestion
// analysis) moved into pkg/stave (exempt*.go); the commands keep only flag
// wiring, confirmation messages, the stdout write, and the validate exit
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
		t.Errorf("cmd/exempt/ production code may import only pkg/stave, cmd/cmdutil, internal/cli, stdlib, and the three\n"+
			"exempt CLI helpers (see docs/architecture/overview.md 'Layer Rules').\n"+
			"Forbidden internal imports:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}
