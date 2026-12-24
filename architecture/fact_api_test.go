package architecture_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// RS20 (reasoning-spec.md §4.2): pkg/stave's fact API is format-free.
// Encoders and engines belong to the tools that read the facts.
var formatWords = regexp.MustCompile(`SIR|SMT|Souffl|Datalog|JSONL`)

var solverImports = []string{"smtlib", "z3", "cvc5", "souffle", "stave-reason"}

func TestFactAPI_FormatFree(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "../pkg/stave", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse pkg/stave: %v", err)
	}
	for _, p := range pkgs {
		for name, f := range p.Files {
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					checkName(t, name, d.Name.Name)
					if d.Name.IsExported() && takesWriterAndFacts(d.Type) {
						t.Errorf("%s: %s takes an io.Writer and facts: encoders do not belong in pkg/stave", name, d.Name.Name)
					}
				case *ast.GenDecl:
					for _, s := range d.Specs {
						switch s := s.(type) {
						case *ast.TypeSpec:
							checkName(t, name, s.Name.Name)
						case *ast.ValueSpec:
							for _, n := range s.Names {
								checkName(t, name, n.Name)
							}
						}
					}
				}
			}
		}
	}
	out, err := exec.Command("go", "list", "-deps", "../pkg/stave").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for dep := range strings.FieldsSeq(string(out)) {
		for _, bad := range solverImports {
			if strings.Contains(dep, bad) {
				t.Errorf("pkg/stave reaches %s: no encoder or solver package", dep)
			}
		}
	}
}

func checkName(t *testing.T, file, name string) {
	t.Helper()
	if ast.IsExported(name) && formatWords.MatchString(name) {
		t.Errorf("%s: exported %s names a format or engine", file, name)
	}
}

func takesWriterAndFacts(ft *ast.FuncType) bool {
	var writer, facts bool
	for _, p := range ft.Params.List {
		s := types(p.Type)
		writer = writer || s == "io.Writer"
		facts = facts || strings.Contains(s, "Fact")
	}
	return writer && facts
}

func types(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.SelectorExpr:
		return types(e.X) + "." + e.Sel.Name
	case *ast.Ident:
		return e.Name
	case *ast.ArrayType:
		return "[]" + types(e.Elt)
	case *ast.StarExpr:
		return "*" + types(e.X)
	}
	return ""
}
