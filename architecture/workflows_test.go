package architecture_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// writesExpected finds a step that writes the results that tests compare with.
// shortcut: it sees names, not what a make target does. Follow the targets if
// one that regenerates gets another name.
var writesExpected = regexp.MustCompile(`regen(erate-)?goldens|golden-(update|one|fixture)|UPDATE_GOLDEN|go test.*\s-update\b`)

// canPush finds a push, or the right to push in any other way.
var canPush = regexp.MustCompile(`\bgit\b[^|;&]*\spush\b|contents:\s*["']?write\b|write-all`)

// mayPush lists the workflows that need that right, and why. No test compares
// with what they write.
var mayPush = map[string]string{
	"release.yml":               "creates the GitHub release",
	"monthly-catalog-sweep.yml": "saves its own report in docs-internal/monthly-sweeps",
}

// workflowProblems says what is wrong with the workflow file called name.
func workflowProblems(name, text string) (problems []string) {
	permissions := false
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, " #")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		permissions = permissions || strings.HasPrefix(line, "permissions:")
		if writesExpected.MatchString(line) {
			problems = append(problems, "writes expected results: "+line)
		}
		if _, ok := mayPush[name]; !ok && canPush.MatchString(line) {
			problems = append(problems, "can push to main: "+line)
		}
	}
	if !permissions {
		problems = append(problems, "has no permissions:, so it may get the right to push")
	}
	return problems
}

// If CI writes the expected results with the new code, the tests compare the
// program with itself and no change can fail. A developer updates them with
// make regenerate-goldens or golden-update, and commits them for review.
func TestWorkflowsNeverWriteExpectedResults(t *testing.T) {
	files, err := filepath.Glob("../.github/workflows/*.y*ml")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no workflows found in ../.github/workflows")
	}
	for _, f := range files {
		text, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range workflowProblems(filepath.Base(f), string(text)) {
			t.Errorf("%s %s", filepath.Base(f), p)
		}
	}
}

func TestWorkflowProblems(t *testing.T) {
	const ok = "permissions:\n  contents: read\n"
	for text, want := range map[string]int{
		ok: 0,
		ok + "# make regenerate-goldens, git push\n":               0,
		ok + "run: make test-shard SHARD=1 # not golden-update\n":  0,
		ok + "run: make regenerate-goldens golden-update-all\n":    1,
		ok + "run: go run ./internal/tools/regengoldens\n":         1,
		ok + "run: make golden-fixture FILTER=s3\n":                1,
		ok + "env:\n  UPDATE_GOLDEN: 1\n":                          1,
		ok + "run: go test ./cmd -update\n":                        1,
		ok + "run: |\n  git add -A\n  git push origin HEAD:main\n": 1,
		ok + "run: git -C . push\n":                                1,
		"permissions:\n  contents: write\n":                        1,
		"permissions: write-all\n":                                 1,
		"jobs:\n  a:\n    steps: []\n":                             1,
	} {
		if got := workflowProblems("ci.yml", text); len(got) != want {
			t.Errorf("%q: got %q, want %d problems", text, got, want)
		}
	}
	if got := workflowProblems("release.yml", "permissions:\n  contents: write\n"); len(got) != 0 {
		t.Errorf("release.yml may create a release: %q", got)
	}
}
