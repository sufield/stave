package docsverify

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd"
)

var (
	// staveCall is a call of stave: what comes before it, and its arguments up to
	// the end of the line, the code font or the shell command.
	staveCall = regexp.MustCompile("(^|[\\s`\"'(|/])stave ([a-z-][^`|;&<>)\"'\n]*)([`\"']?)")
	subName   = regexp.MustCompile(`^[a-z][a-z-]*$`)
	longFlag  = regexp.MustCompile(`^--([a-z][a-z-]*)`)
)

// notCalls are files that name commands that don't exist, with the reason.
var notCalls = map[string]string{
	"CHANGELOG.md":                     "history",
	"docs/superpowers":                 "plans, as they were then",
	"docs/DEVELOPMENT.md":              "lists wrong names as wrong",
	".github/workflows/docs-drift.yml": "the patterns of removed commands",
	"internal/reasoning-specs/fm-034-snapshot-freshness.yaml": "a spec that proposes new flags",
}

// Every stave command and flag in the public docs, examples and code exists.
// TestDocumentationCommands runs only the bash blocks of docs/*.md that aren't
// marked doctest:skip. This one reads all text, and runs nothing.
func TestNamedCommandsExist(t *testing.T) {
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	app.Root.InitDefaultHelpCmd()
	app.Root.InitDefaultCompletionCmd()
	// Folders that aren't in the public repo, and test data.
	private := []string{"docs-internal", "vendor", "graphify-out", "catalog-checks", "formal", "visuals", "testdata", "node_modules", "dev", "dist-local"}
	exts := []string{".md", ".yaml", ".yml", ".sh", ".py", ".go", ".json", ".smt2", ".dl", ".lp", ".sql", ".tf"}
	calls := 0
	read := func(name, path string) {
		if info, statErr := os.Stat(path); statErr != nil || info.Size() > 1<<20 {
			return // generated data
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		text := regexp.MustCompile(`\\\n[ \t#/]*`).ReplaceAllString(string(data), " ")
		for _, m := range staveCall.FindAllStringSubmatch(text, -1) {
			calls++
			if wrong := wrongName(app.Root, m[1] != "" && m[1] == m[3], strings.Fields(m[2])); wrong != "" {
				t.Errorf("%s: stave has no %s: stave %s", name, wrong, strings.TrimSpace(m[2]))
			}
		}
	}
	visit := func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, _ := filepath.Rel("../..", path)
		rel = filepath.ToSlash(rel)
		hidden := strings.HasPrefix(rel, ".") && rel != "." && rel != ".github" && d.IsDir() && !strings.Contains(rel, "/")
		switch {
		case d.IsDir() && (hidden || slices.Contains(private, d.Name()) || notCalls[rel] != ""):
			return fs.SkipDir
		case d.IsDir(), notCalls[rel] != "", strings.HasSuffix(path, "_test.go"):
			return nil
		case slices.Contains(exts, filepath.Ext(path)), d.Name() == "Makefile", d.Name() == "Dockerfile":
			read(rel, path)
		}
		return nil
	}
	// The public repo has the skills in skills/. In the monorepo they are beside stave/.
	skills := "../../skills/superpowers"
	if _, err = os.Stat(skills); err != nil {
		skills = "../../../skills/superpowers"
	}
	for _, root := range []string{"../..", skills} {
		if err = filepath.WalkDir(root, visit); err != nil {
			t.Fatal(err)
		}
	}
	if calls < 100 {
		t.Errorf("found only %d calls", calls)
	}
}

// wrongName returns the first command or flag of the call that doesn't exist.
// A sentence can also say "stave" and a word. So an unknown command counts only
// between quotes or with a flag. And two words in a row end the call.
func wrongName(c *cobra.Command, quoted bool, args []string) string {
	flagAt := slices.IndexFunc(args, longFlag.MatchString)
	if flagAt == 0 && c.Flag(strings.TrimPrefix(args[0], "--")) == nil || args[0] == "stave" {
		return "" // an argument of another program, such as ./cmd/stave
	}
	isCall := flagAt > 0 || quoted && len(args) <= 3
	isCall = isCall && !slices.ContainsFunc(args, func(a string) bool {
		return strings.ContainsAny(a, "${") || slices.Contains([]string{"a", "an", "the", "is", "not"}, a)
	})
	words := 0
	for i, arg := range args {
		name := strings.TrimRight(arg, ".,:")
		if c.HasSubCommands() && subName.MatchString(name) && words == 0 {
			if sub, _, err := c.Find([]string{name}); err == nil && sub != c {
				c = sub
				continue
			}
			if i == 0 && isCall {
				return "command " + name
			}
		}
		if m := longFlag.FindStringSubmatch(arg); m != nil {
			words = 0
			if m[1] != "help" && m[1] != "version" && c.Flag(m[1]) == nil && c.InheritedFlags().Lookup(m[1]) == nil {
				return "flag --" + m[1] + " on " + c.CommandPath()
			}
			continue
		}
		if words++; words == 2 && subName.MatchString(name) {
			return ""
		}
	}
	return ""
}

func TestWrongName(t *testing.T) {
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		"run `stave apply --observations obs`":           "",
		"run `stave apply --input obs`":                  "flag --input on stave apply",
		"# stave export compliance --profile-file x":     "command export",
		"run `stave packs list`":                         "command packs",
		"stave ci baseline --out x":                      "flag --out on stave ci baseline",
		"the stave binary reads files":                   "",
		"stave ci gate refuses a report made with --all": "",
	} {
		m := staveCall.FindStringSubmatch(text)
		if got := wrongName(app.Root, m[1] != "" && m[1] == m[3], strings.Fields(m[2])); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
