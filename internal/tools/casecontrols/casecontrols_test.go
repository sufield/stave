package casecontrols

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	const own, copied = "id: CTL.TEST.001\n", "id: CTL.A.001\napplicable_asset_types: [bucket]\nscope_tags: [aws]\n"
	const bucket = `{"type":"bucket","vendor":"aws"}`
	for _, tc := range []struct{ name, copies, list, control, asset, err string }{
		{name: "catalog and test-only", list: "CTL.A.001\n", control: own, asset: bucket},
		{name: "unknown ID", list: "CTL.A.002\n", asset: bucket, err: "CTL.A.002 is not in the catalog"},
		{name: "a copy", control: copied, asset: bucket, err: "copy of a catalog control"},
		{name: "a known copy", copies: "case\n", control: copied, asset: bucket},
		{name: "listed without a copy", copies: "case\n", control: own, asset: bucket, err: "remove case from"},
		{name: "another type", list: "CTL.A.001\n", asset: `{"type":"queue","vendor":"aws"}`, err: "CTL.A.001 applies to no asset"},
		{name: "another vendor", list: "CTL.A.001\n", asset: `{"type":"bucket","vendor":"m365"}`, err: "CTL.A.001 applies to no asset"},
		{name: "another type, on purpose", list: "CTL.A.001 # applies to no asset: a queue isn't a bucket\n", control: own, asset: `{"type":"queue","vendor":"aws"}`},
		{name: "marked for nothing", list: "CTL.A.001 # applies to no asset: wrong\n", asset: bucket, err: "remove the mark"},
		{name: "mark without a reason", list: "CTL.A.001 # applies to no asset\n", asset: `{"type":"queue","vendor":"aws"}`, err: "say why"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c, caseDir := testCase(t, map[string]string{
				CopiesFile:                                    tc.copies,
				"case/controls.txt":                           tc.list,
				"case/controls/own.yaml":                      tc.control,
				"case/observations/b.json":                    `{"snapshots":[{"assets":[` + tc.asset + `]}]}`,
				"case/observations/a.json":                    "broken on purpose",
				catalog + "/a/CTL.A.001.yaml":                 copied,
				catalog + "/_triage/overrides/CTL.A.001.yaml": "x: y\n",
			})
			err := c.Write(caseDir, dir)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("error %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.list != "" {
				for _, f := range []string{"CTL.A.001.yaml", "own.yaml", "_triage/overrides/CTL.A.001.yaml"} {
					if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
}

// Without its copy, a case gets the catalog's control and keeps its own.
func TestWriteWithoutCopies(t *testing.T) {
	dir := t.TempDir()
	c, caseDir := testCase(t, map[string]string{
		CopiesFile:                    "case\n",
		"case/controls/copy.yaml":     "id: CTL.A.001\nname: old\n",
		"case/controls/own.yaml":      "id: CTL.TEST.001\n",
		"case/observations/a.json":    `{"assets":[{"type":"bucket","vendor":"aws"}]}`,
		catalog + "/a/CTL.A.001.yaml": "id: CTL.A.001\nname: new\n",
	})
	if !c.HasCopies("case") || c.HasCopies("other") {
		t.Error("HasCopies doesn't read the list")
	}
	if err := c.WriteWithoutCopies(caseDir, dir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "CTL.A.001.yaml"))
	if err != nil || !strings.Contains(string(got), "new") {
		t.Errorf("%q, %v: want the catalog's control", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "own.yaml")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "copy.yaml")); err == nil {
		t.Error("the copy is still there")
	}
}

// testCase writes files into a new stave folder; case/ is the folder of an e2e
// case.
func testCase(t *testing.T, files map[string]string) (c *Cases, caseDir string) {
	t.Helper()
	root := t.TempDir()
	caseDir = filepath.Join(root, "testdata", "e2e", "case")
	for p, text := range files {
		full := filepath.Join(root, p)
		if rest, ok := strings.CutPrefix(p, "case/"); ok {
			full = filepath.Join(caseDir, rest)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return c, caseDir
}
