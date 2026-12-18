package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// stavePrefix finds each "stave <words>" run inside a string literal.
var stavePrefix = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(&|;])stave((?: [a-z][a-z0-9-]*)+)`)

// TestHintCommandsExist checks that every `stave ...` command suggested
// by the CLI's hints and the project inspector names a registered
// command. A deleted or renamed command must not stay in a hint.
func TestHintCommandsExist(t *testing.T) {
	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	for _, dir := range []string{"../internal/cli/ui", "../pkg/stave/status"} {
		for _, s := range stringLiterals(t, dir) {
			for _, m := range stavePrefix.FindAllStringSubmatch(s, -1) {
				if bad := unknownCommand(app.Root, strings.Fields(m[1])); bad != "" {
					t.Errorf("%s: hint %q names %q, which is not a stave command", dir, "stave"+m[1], bad)
				}
			}
		}
	}
}

// unknownCommand walks words down the command tree and returns the first
// word that is not a command where one is required, or "" if all resolve.
func unknownCommand(root *cobra.Command, words []string) string {
	cur := root
	for i, w := range words {
		var next *cobra.Command
		for _, c := range cur.Commands() {
			if c.Name() == w || c.HasAlias(w) {
				next = c
				break
			}
		}
		if next == nil {
			// The root and command groups need a subcommand; a runnable
			// command may take the word as a positional argument.
			if i == 0 || !cur.Runnable() {
				return strings.Join(words[:i+1], " ")
			}
			return ""
		}
		cur = next
	}
	return ""
}

// stringLiterals returns every string literal in the non-test Go files of dir.
func stringLiterals(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if v, err := strconv.Unquote(lit.Value); err == nil {
					out = append(out, v)
				}
			}
			return true
		})
	}
	return out
}
