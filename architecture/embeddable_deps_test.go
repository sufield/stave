package architecture_test

import (
	"os/exec"
	"strings"
	"testing"
)

// The embeddable surface (pkg/stave) and the decision core
// (internal/core) must stay free of CLI, process, network, templating
// and cloud SDK code, so a Go program can embed Stave without pulling
// them in. Transitive: nothing these packages reach may import them.
var forbiddenAnywhere = []string{
	"github.com/spf13/cobra",
	"github.com/spf13/pflag",
	"net/http",
	"os/exec",
	"html/template",
	"github.com/aws/",
}

// text/template arrives transitively through cel-go, so it is
// forbidden only as a direct import of this module's packages.
var forbiddenDirect = []string{"text/template"}

func TestEmbeddableDeps(t *testing.T) {
	const module = "github.com/sufield/stave/"
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}\t{{join .Imports \" \"}}",
		"../pkg/stave/...", "../internal/core/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		pkg, imports, _ := strings.Cut(line, "\t")
		for _, bad := range forbiddenAnywhere {
			if pkg == bad || (strings.HasSuffix(bad, "/") && strings.HasPrefix(pkg, bad)) {
				t.Errorf("pkg/stave or internal/core reaches %s", pkg)
			}
		}
		if !strings.HasPrefix(pkg, module) {
			continue
		}
		for imp := range strings.FieldsSeq(imports) {
			for _, bad := range forbiddenDirect {
				if imp == bad {
					t.Errorf("%s imports %s", pkg, imp)
				}
			}
			if strings.HasPrefix(imp, module+"cmd/") {
				t.Errorf("%s imports %s: the core and library must not depend on cmd", pkg, imp)
			}
		}
	}
}
