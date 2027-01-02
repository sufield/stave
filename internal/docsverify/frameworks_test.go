package docsverify

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const complianceFrameworks = "docs/reference/compliance-frameworks.md"

// The checklist table has each file of data/frameworks once, with its name and
// its number of items.
func TestComplianceFrameworksChecklists(t *testing.T) {
	type row struct {
		name  string
		items int
	}
	rows := map[string]row{}
	// | Checklist | File | Items |
	for _, m := range regexp.MustCompile("(?m)^\\| (.+) \\| `([^`]+\\.yaml)` \\| (\\d+) \\|$").FindAllStringSubmatch(readDoc(t, complianceFrameworks), -1) {
		items, err := strconv.Atoi(m[3])
		if err != nil {
			t.Fatal(err)
		}
		if _, twice := rows[m[2]]; twice {
			t.Errorf("%s is listed twice", m[2])
		}
		rows[m[2]] = row{strings.ReplaceAll(m[1], "`", ""), items}
	}
	intro, _, _ := strings.Cut(section(t, readDoc(t, complianceFrameworks), "## Framework checklists"), "| Checklist")
	files, err := filepath.Glob("../../data/frameworks/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no checklists: %v", err)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var list struct {
			Name     string           `yaml:"name"`
			Standard string           `yaml:"standard"`
			Checks   []map[string]any `yaml:"checks"`
		}
		if err := yaml.Unmarshal(raw, &list); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		file := filepath.Base(path)
		want := row{list.Name + list.Standard, len(list.Checks)} // a file has one of the two
		if got, listed := rows[file]; !listed {
			t.Errorf("%s isn't on the page", file)
		} else if got != want {
			t.Errorf("%s: the page says %v, the file %v", file, got, want)
		}
		delete(rows, file)
		if names := strings.Contains(string(raw), "CTL."); names != strings.Contains(intro, "`"+file+"`") {
			t.Errorf("%s names controls: %v, the page says otherwise", file, names)
		}
	}
	for file := range rows {
		t.Errorf("%s is on the page, but not in data/frameworks", file)
	}
}

// The NIST rows name the families and functions that have a file.
func TestComplianceFrameworksNIST(t *testing.T) {
	doc := readDoc(t, complianceFrameworks)
	for dir, prefix := range map[string]string{"nist-800-53": "nist-", "nist-csf-2": "csf-"} {
		m := regexp.MustCompile(`\(\.\./` + dir + `/README\.md\) \| (.+) \|`).FindStringSubmatch(doc)
		if m == nil {
			t.Errorf("no row for %s", dir)
			continue
		}
		listed := map[string]bool{}
		for name := range strings.SplitSeq(strings.ToLower(m[1]), ", ") {
			listed[prefix+name+".yaml"] = true
		}
		files, err := filepath.Glob("../../docs/" + dir + "/*.yaml")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if !listed[filepath.Base(f)] {
				t.Errorf("the row for %s lacks %s", dir, filepath.Base(f))
			}
			delete(listed, filepath.Base(f))
		}
		for name := range listed {
			t.Errorf("%s has no %s", dir, name)
		}
	}
}

// data/README.md shows each file and folder of data/, and each checklist.
func TestDataReadme(t *testing.T) {
	doc := readDoc(t, "data/README.md")
	_, tree, _ := strings.Cut(section(t, doc, "## Directory Layout"), "data/\n")
	compare := func(what, dir string, listed [][]string) {
		t.Helper()
		onPage := map[string]bool{"README.md": true}
		for _, m := range listed {
			onPage[m[1]] = true
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !onPage[e.Name()] && !strings.HasPrefix(e.Name(), ".") {
				t.Errorf("the %s lacks %s", what, e.Name())
			}
			delete(onPage, e.Name())
		}
		delete(onPage, "README.md")
		for name := range onPage {
			t.Errorf("the %s has %s, which doesn't exist", what, name)
		}
	}
	compare("layout", "../../data", regexp.MustCompile(`(?m)^[├└]── ([\w.-]+)`).FindAllStringSubmatch(tree, -1))
	compare("list of checklists", "../../data/frameworks",
		regexp.MustCompile("(?m)^\\| `([\\w.-]+\\.yaml)` \\|").FindAllStringSubmatch(section(t, doc, "## frameworks/"), -1))
}
