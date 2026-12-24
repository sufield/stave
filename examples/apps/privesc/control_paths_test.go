package privesc_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/sufield/transform/iam"
)

var escalationField = regexp.MustCompile(`identity\.escalation\.([a-z0-9_]+)`)

// TestControlPaths: every escalation path a control reads (Stave's catalog,
// read only, and this app's own controls) is produced by the transform
// (paths.json) or listed with a reason in not_collected.json. It catches
// name mix-ups a schema cannot: PUTUSERPOLICY.001 reads put_user_policy_self,
// PUTUSERPOLICY.NOCONDITION.001 reads put_user_policy. A listed field that
// is produced, or that no control reads any more, fails too.
func TestControlPaths(t *testing.T) {
	read := map[string][]string{} // field -> controls reading it
	stave := strings.TrimSpace(goList(t, "-m", "-f", "{{.Dir}}", "github.com/sufield/stave"))
	for _, dir := range []string{filepath.Join(stave, "internal", "controls"), "demo/cmd/privesc-demo/controls"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range escalationField.FindAllStringSubmatch(string(b), -1) {
				read[m[1]] = append(read[m[1]], strings.TrimSuffix(filepath.Base(p), ".yaml"))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(read) == 0 {
		t.Fatal("no control reads an escalation field: wrong catalog path?")
	}
	paths, err := iam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	produced := map[string]bool{}
	for _, f := range iam.Fields(paths) {
		produced[f] = true
	}
	var listed []struct{ Field, Reason string }
	// The transform module's own copy, wherever go resolved it.
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/sufield/transform").Output()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "iam", "not_collected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &listed); err != nil {
		t.Fatal(err)
	}
	notCollected := map[string]bool{}
	for _, l := range listed {
		notCollected[l.Field] = true
		switch {
		case strings.TrimSpace(l.Reason) == "":
			t.Errorf("not_collected %s: no reason", l.Field)
		case produced[l.Field]:
			t.Errorf("not_collected %s: the transform produces it", l.Field)
		case read[l.Field] == nil:
			t.Errorf("not_collected %s: no control reads it any more", l.Field)
		}
	}
	var fields []string
	for f := range read {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	for _, f := range fields {
		sort.Strings(read[f])
		read[f] = slices.Compact(read[f])
		if !produced[f] && !notCollected[f] {
			t.Errorf("%s (read by %s) is neither produced nor listed in not_collected.json", f, strings.Join(read[f], ", "))
		}
	}
	for f := range produced {
		if read[f] == nil {
			t.Errorf("the transform produces %s, which no control reads", f)
		}
	}
}
