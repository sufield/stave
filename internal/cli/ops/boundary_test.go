package ops

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestCLILayerNeverImportsCmd keeps the cmd/ → internal/cli/** dependency
// one-way: the CLI layer is shared by every subcommand and must not reach
// back into any command package.
func TestCLILayerNeverImportsCmd(t *testing.T) {
	const cmdPrefix = `"github.com/sufield/stave/cmd`
	root := filepath.Join("..") // internal/cli
	fset := token.NewFileSet()
	var offenders []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			return perr
		}
		for _, imp := range f.Imports {
			if strings.HasPrefix(imp.Path.Value, cmdPrefix) {
				offenders = append(offenders, path+": "+imp.Path.Value)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(offenders) > 0 {
		t.Errorf("internal/cli/** must not import cmd/:\n  %s", strings.Join(offenders, "\n  "))
	}
}
