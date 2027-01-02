package stave_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The exported surface of pkg/stave can only shrink. A new export fails this
// test: check it against the Non-Goals in docs/ARCHITECTURE.md (anything that
// can be built from out.v0.1 alone belongs outside core), then add its row to
// testdata/exported_api.txt by hand. Removing an export means removing its row.
func TestExportedAPIRatchet(t *testing.T) {
	got := exportedAPI(t)
	raw, err := os.ReadFile("testdata/exported_api.txt")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range strings.Split(string(raw), "\n") {
		l, _, _ = strings.Cut(l, "#") // a comment, or the callers of the export
		if l = strings.TrimSpace(l); l != "" {
			want = append(want, l)
		}
	}
	for _, n := range got {
		if !slices.Contains(want, n) {
			t.Errorf("new export %s: check it against the Non-Goals in docs/ARCHITECTURE.md, then add it to testdata/exported_api.txt", n)
		}
	}
	for _, n := range want {
		if !slices.Contains(got, n) {
			t.Errorf("%s is no longer exported: remove its row from testdata/exported_api.txt", n)
		}
	}
}

// exportedAPI lists every exported top-level name and exported method in
// pkg/stave and its subpackages, as "<pkg dir>.<Name>" or "<pkg dir>.<Type>.<Method>".
func exportedAPI(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), "_")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if perr != nil {
			return perr
		}
		pkg := filepath.ToSlash(filepath.Join("stave", filepath.Dir(path)))
		pkg = strings.TrimSuffix(pkg, "/.")
		for _, decl := range f.Decls {
			switch dd := decl.(type) {
			case *ast.FuncDecl:
				if !dd.Name.IsExported() {
					continue
				}
				if dd.Recv == nil {
					out = append(out, pkg+"."+dd.Name.Name)
				} else if recv := recvName(dd.Recv.List[0].Type); ast.IsExported(recv) {
					out = append(out, pkg+"."+recv+"."+dd.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range dd.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							out = append(out, pkg+"."+s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								out = append(out, pkg+"."+n.Name)
							}
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func recvName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return recvName(x.X)
	case *ast.IndexExpr:
		return recvName(x.X)
	case *ast.IndexListExpr:
		return recvName(x.X)
	case *ast.Ident:
		return x.Name
	}
	return ""
}
