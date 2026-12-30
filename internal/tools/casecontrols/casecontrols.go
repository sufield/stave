// Package casecontrols puts together the controls of an e2e case: the catalog
// controls that controls.txt names, and the test-only ones in controls/. A case
// has no copy of a catalog control, so a changed control changes its result.
package casecontrols

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
)

const catalog = "internal/controls"

// CopiesFile lists the cases that still test a copy of a catalog control.
// It may only shrink: name the control in the case's controls.txt instead.
const CopiesFile = "testdata/e2e_copies.txt"

var idLine = regexp.MustCompile(`(?m)^id:\s*["']?([^"'\s]+)`)

// Cases knows where the catalog's controls are and which cases keep copies.
type Cases struct {
	root   string
	files  map[string]string // control ID -> catalog file, which is named after it
	copies []string
}

// Load reads the catalog's file names and CopiesFile. root is the stave folder.
func Load(root string) (*Cases, error) {
	c := &Cases{root: root, files: map[string]string{}}
	err := filepath.WalkDir(filepath.Join(root, catalog), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), "_") {
			return fs.SkipDir
		}
		if id, ok := strings.CutSuffix(d.Name(), ".yaml"); ok {
			c.files[id] = p
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	list, err := os.ReadFile(filepath.Join(root, CopiesFile))
	c.copies = strings.Fields(string(list))
	return c, err
}

// HasCopies tells whether CopiesFile lists the case.
func (c *Cases) HasCopies(name string) bool { return slices.Contains(c.copies, name) }

// Write fills dir with the controls of the case in caseDir.
func (c *Cases) Write(caseDir, dir string) error { return c.write(caseDir, dir, false) }

// WriteWithoutCopies does the same with the catalog's control in place of each
// copy. A case that passes this way needs no copy.
func (c *Cases) WriteWithoutCopies(caseDir, dir string) error { return c.write(caseDir, dir, true) }

func (c *Cases) write(caseDir, dir string, withoutCopies bool) error {
	text, err := os.ReadFile(filepath.Join(caseDir, "controls.txt"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lines := strings.Split(string(text), "\n")
	copies, err := c.writeOwn(caseDir, dir, withoutCopies)
	if err != nil {
		return err
	}
	if withoutCopies {
		lines = append(lines, copies...)
	}
	assets, err := assetsOf(caseDir)
	if err != nil {
		return err
	}
	for _, line := range lines {
		id, comment, _ := strings.Cut(line, "#")
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if err := c.checkApplies(id, comment, assets); err != nil {
			return fmt.Errorf("%s/controls.txt: %w", caseDir, err)
		}
		if err := copyFile(c.files[id], filepath.Join(dir, id+".yaml")); err != nil {
			return err
		}
		override := filepath.Join("_triage", "overrides", id+".yaml")
		err := copyFile(filepath.Join(c.root, catalog, override), filepath.Join(dir, override))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// noAsset marks a line of controls.txt whose control applies to no asset of
// the case, because the case tests exactly that. The reason follows a colon.
const noAsset = "applies to no asset"

// checkApplies fails if the catalog control id applies to no asset of the case.
// Such a case passes whatever the control says.
func (c *Cases) checkApplies(id, comment string, assets []asset.Asset) error {
	src, ok := c.files[id]
	if !ok {
		return fmt.Errorf("%s is not in the catalog", id)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	var ctl struct {
		Types []kernel.AssetType `yaml:"applicable_asset_types"`
		Tags  []kernel.ScopeTag  `yaml:"scope_tags"`
	}
	if err := yaml.Unmarshal(b, &ctl); err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	applies := slices.ContainsFunc(assets, func(a asset.Asset) bool {
		return (len(ctl.Types) == 0 || slices.Contains(ctl.Types, a.Type)) && kernel.AppliesToVendor(ctl.Tags, a.Vendor)
	})
	reason, marked := strings.CutPrefix(strings.TrimSpace(comment), noAsset)
	switch {
	case applies && marked:
		return fmt.Errorf("%s applies to an asset of this case: remove the mark %q", id, noAsset)
	case !applies && !marked:
		return fmt.Errorf("%s applies to no asset of this case, so the case doesn't test it. Correct the asset type, or, if that is what the case tests, write: %s # %s: <why>", id, id, noAsset)
	case marked && strings.Trim(reason, ": ") == "":
		return fmt.Errorf("%s: say why after %q", id, noAsset)
	}
	return nil
}

// assetsOf returns the assets in the snapshots of a case.
func assetsOf(caseDir string) ([]asset.Asset, error) {
	type snapshot struct {
		Assets []asset.Asset `json:"assets"`
	}
	var out []asset.Asset
	err := filepath.WalkDir(caseDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".json" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var doc struct {
			snapshot
			Snapshots []snapshot `json:"snapshots"`
		}
		if json.Unmarshal(b, &doc) != nil {
			return nil // broken on purpose, or not a snapshot
		}
		for _, s := range append(doc.Snapshots, doc.snapshot) {
			out = append(out, s.Assets...)
		}
		return nil
	})
	return out, err
}

// writeOwn copies the case's own control files, and returns the IDs of the
// ones that are copies of catalog controls. withoutCopies leaves those out.
func (c *Cases) writeOwn(caseDir, dir string, withoutCopies bool) (copies []string, err error) {
	own, err := filepath.Glob(filepath.Join(caseDir, "controls", "*"))
	if err != nil {
		return nil, err
	}
	listed := c.HasCopies(filepath.Base(caseDir))
	for _, f := range own {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if m := idLine.FindSubmatch(b); m != nil && c.files[string(m[1])] != "" {
			if !listed {
				return nil, fmt.Errorf("%s is a copy of a catalog control: name %s in controls.txt instead", f, m[1])
			}
			copies = append(copies, string(m[1]))
			if withoutCopies {
				continue
			}
		}
		if err := copyFile(f, filepath.Join(dir, filepath.Base(f))); err != nil {
			return nil, err
		}
	}
	if listed && len(copies) == 0 {
		return nil, fmt.Errorf("remove %s from %s: it has no copy of a catalog control", filepath.Base(caseDir), CopiesFile)
	}
	return copies, nil
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600)
}

// Dir returns a temporary folder with the controls of one case, for a test
// that reads an e2e case itself. root is the stave folder.
func Dir(t testing.TB, root, name string) string {
	t.Helper()
	c, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := c.Write(filepath.Join(root, "testdata", "e2e", name), dir); err != nil {
		t.Fatal(err)
	}
	return dir
}
