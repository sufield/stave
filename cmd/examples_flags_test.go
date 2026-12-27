package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// staveCall finds a call of stave in a script or a README: the binary, as a
// name or a variable, then the subcommand, with or without quotes and commas.
var staveCall = regexp.MustCompile(`(?:^|[\s"'\x60(/])(?:stave|\$\{?(?:STAVE|STAVE_BIN|stave_bin|stave)\}?|stave_bin\(\))["']?,?[ \t\n]+["']?([a-z][a-z-]*)\b`)

var longFlag = regexp.MustCompile(`(?:^|[\s"'\[])--([a-z][a-z0-9-]*)`)

// TestExampleFlagsExist checks that every flag the examples pass to stave
// is a flag of that command.
func TestExampleFlagsExist(t *testing.T) {
	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	calls := 0
	err = filepath.WalkDir("../examples", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "apps" { // separate modules that don't run the CLI
				return fs.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".sh", ".py", ".md":
		default:
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		n, bad := unknownFlags(app.Root, string(raw))
		calls += n
		for _, b := range bad {
			t.Errorf("%s: %s", path, b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls < 50 {
		t.Errorf("found only %d stave calls in examples/: is staveCall still right?", calls)
	}
}

// unknownFlags returns the number of stave calls in text and the flags that
// their commands don't have.
func unknownFlags(root *cobra.Command, text string) (calls int, bad []string) {
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, m := range staveCall.FindAllStringSubmatchIndex(text, -1) {
		args := text[m[2]:]
		if strings.Contains(text[m[0]:m[2]], ",") { // a Python list
			args = untilBracket(args)
		} else if i := strings.IndexAny(args, "\n|;&>`#"); i >= 0 {
			args = args[:i]
		}
		cmd, _, err := root.Find(strings.Fields(strings.NewReplacer(`"`, " ", "'", " ", ",", " ").Replace(args)))
		if err != nil || cmd == root {
			continue // prose, such as "stave finds"
		}
		calls++
		for _, f := range longFlag.FindAllStringSubmatch(args, -1) {
			if f[1] != "help" && cmd.Flags().Lookup(f[1]) == nil && cmd.InheritedFlags().Lookup(f[1]) == nil {
				bad = append(bad, cmd.CommandPath()+" has no flag --"+f[1])
			}
		}
	}
	return calls, bad
}

// untilBracket returns s up to the bracket that closes the list s is in.
func untilBracket(s string) string {
	depth := 0
	for i, r := range s {
		switch r {
		case '[':
			depth++
		case ']':
			if depth == 0 {
				return s[:i]
			}
			depth--
		}
	}
	return s
}

func TestUnknownFlags(t *testing.T) {
	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	for _, tc := range []struct {
		text string
		bad  int
	}{
		{"./stave apply --observations x --eval-time y", 0},
		{"\"$stave_bin\" apply \\\n  --observations x \\\n  --now y", 1},
		{"[\n  stave_bin(), \"apply\",\n  \"--observations\", x[\"y\"],\n  \"--now\", y,\n]", 1},
		{"stave apply --observations x | other --now y", 0},
		{"stave-reason export --now y", 0},
	} {
		if _, bad := unknownFlags(app.Root, tc.text); len(bad) != tc.bad {
			t.Errorf("%q: %q, want %d", tc.text, bad, tc.bad)
		}
	}
}
