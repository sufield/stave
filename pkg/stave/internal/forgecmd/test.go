package forgecmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// fixtureFile / fixtureResource are the minimal fixture JSON shape shared by
// Scaffold (writer) and Test (reader).
type fixtureFile struct {
	Resources []fixtureResource `json:"resources"`
}

// fixtureShapes is what Test reads: Scaffold's "resources" list, an
// obs.v0.1 snapshot's "assets" (what ForgeGenerate writes), or a bundle's
// "snapshots" (the latest one is used).
type fixtureShapes struct {
	Resources []fixtureResource `json:"resources"`
	Assets    []asset.Asset     `json:"assets"`
	Snapshots []struct {
		Assets []asset.Asset `json:"assets"`
	} `json:"snapshots"`
}

// fixtureShapeHelp names the fixture shapes Test accepts.
const fixtureShapeHelp = `a JSON file with a top-level "resources" list (stave-forge scaffold), ` +
	`an obs.v0.1 snapshot with an "assets" list (what stave-forge new writes), ` +
	`or a bundle with "snapshots"`

type fixtureResource struct {
	AssetID    string         `json:"asset_id"`
	Properties map[string]any `json:"properties"`
}

// Test evaluates a control against pass/fail fixtures (and optionally a real
// snapshot) and returns the assertion report. When any assertion fails it also
// returns a non-nil gating error (the command maps it to exit 4; the report is
// still rendered). It is the library entry point behind `stave forge test`.
// The report's trailing "Nms" is the wall-clock run time (inherently variable).
func Test(controlPath, passFixture, failFixture, snapshotPath string, verbose bool) ([]byte, error) {
	start := time.Now()

	data, err := fsutil.ReadFileLimited(fsutil.CleanUserPath(controlPath))
	if err != nil {
		return nil, fmt.Errorf("read control: %w", err)
	}
	ctl, err := ctlyaml.UnmarshalControlDefinition(data)
	if err != nil {
		return nil, fmt.Errorf("parse control: %w", err)
	}
	if prepErr := ctl.Prepare(); prepErr != nil {
		return nil, fmt.Errorf("prepare control: %w", prepErr)
	}

	celEval, err := stavecel.NewPredicateEval()
	if err != nil {
		return nil, fmt.Errorf("init CEL: %w", err)
	}

	var buf bytes.Buffer
	passed := 0
	failed := 0

	if passFixture != "" {
		p, f, loadErr := testFixture(&buf, &ctl, celEval, passFixture, false, "pass")
		if loadErr != nil {
			return nil, loadErr
		}
		passed += p
		failed += f
	}

	if failFixture != "" {
		p, f, loadErr := testFixture(&buf, &ctl, celEval, failFixture, true, "fail")
		if loadErr != nil {
			return nil, loadErr
		}
		passed += p
		failed += f
	}

	if snapshotPath != "" {
		p, loadErr := testSnapshot(&buf, &ctl, celEval, snapshotPath, verbose)
		if loadErr != nil {
			return nil, loadErr
		}
		passed += p
	}

	elapsed := time.Since(start)
	total := passed + failed
	if total == 0 {
		return nil, &contracts.FixableError{
			Err:    errors.New("forge test: 0 assertions; nothing was checked"),
			Fix:    "Pass --pass and --fail fixtures (or --snapshot), each " + fixtureShapeHelp + ".",
			Reason: "a test that checks no asset cannot show the control works, so it must not pass.",
		}
	}
	fmt.Fprintf(&buf, "\n%d/%d assertions passed in %dms\n", passed, total, elapsed.Milliseconds())

	if failed > 0 {
		return buf.Bytes(), fmt.Errorf("%d assertion(s) failed", failed)
	}
	return buf.Bytes(), nil
}

func testSnapshot(buf *bytes.Buffer, ctl *policy.ControlDefinition, celEval policy.PredicateEval, snapshotPath string, verbose bool) (int, error) {
	snaps, loadErr := observations.LoadFile(snapshotPath)
	if loadErr != nil {
		return 0, fmt.Errorf("load snapshot: %w", loadErr)
	}
	if len(snaps) == 0 {
		return 0, nil
	}
	snap := snaps[len(snaps)-1]
	matchCount := 0
	for i := range snap.Assets {
		unsafe, evalErr := celEval(ctl, snap.Assets[i], nil)
		if evalErr != nil {
			continue
		}
		matchCount++
		if verbose {
			verdict := "pass"
			if unsafe {
				verdict = "fail"
			}
			fmt.Fprintf(buf, "  %s -- snapshot: %s  %s\n", ctl.ID, verdict, snap.Assets[i].ID)
		}
	}
	fmt.Fprintf(buf, "  %s -- snapshot: evaluated %d assets\n", ctl.ID, matchCount)
	return 1, nil
}

func testFixture(
	buf *bytes.Buffer,
	ctl *policy.ControlDefinition,
	celEval policy.PredicateEval,
	fixturePath string,
	expectUnsafe bool,
	label string,
) (passed, failed int, _ error) {
	assets, loadErr := loadFixture(fixturePath)
	if loadErr != nil {
		return 0, 0, fmt.Errorf("load %s fixture: %w", label, loadErr)
	}
	expectVerdict := "pass"
	gotVerdict := "fail"
	if expectUnsafe {
		expectVerdict, gotVerdict = gotVerdict, expectVerdict
	}
	for _, a := range assets {
		unsafe, evalErr := celEval(ctl, a, nil)
		if evalErr != nil {
			fmt.Fprintf(buf, "X %s -- %s fixture: ERROR  %v\n", ctl.ID, label, evalErr)
			failed++
			continue
		}
		if unsafe != expectUnsafe {
			fmt.Fprintf(buf, "X %s -- %s fixture: FAIL (got verdict=%s, expected %s)\n", ctl.ID, label, gotVerdict, expectVerdict)
			writeTrace(buf, a)
			failed++
		} else {
			fmt.Fprintf(buf, "  %s -- %s fixture: PASS (verdict=%s as expected)\n", ctl.ID, label, expectVerdict)
			passed++
		}
	}
	return passed, failed, nil
}

func loadFixture(path string) ([]asset.Asset, error) {
	data, err := fsutil.ReadFileLimited(fsutil.CleanUserPath(path))
	if err != nil {
		return nil, fmt.Errorf("read fixture %s: %w", path, err)
	}

	var f fixtureShapes
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, &contracts.FixableError{
			Err:    fmt.Errorf("parse fixture %s: %w", path, err),
			Fix:    "Pass " + fixtureShapeHelp + ".",
			Reason: "forge test reads the fixture's assets from JSON.",
		}
	}

	var assets []asset.Asset
	switch {
	case len(f.Resources) > 0:
		for _, r := range f.Resources {
			assets = append(assets, asset.Asset{
				ID:         asset.ID(r.AssetID),
				Properties: r.Properties,
			})
		}
	case len(f.Assets) > 0:
		assets = f.Assets
	case len(f.Snapshots) > 0:
		assets = f.Snapshots[len(f.Snapshots)-1].Assets
	}
	if len(assets) == 0 {
		return nil, &contracts.FixableError{
			Err:    fmt.Errorf("fixture %s has no assets", path),
			Fix:    "Pass " + fixtureShapeHelp + ", with at least one asset.",
			Reason: "forge test checks the control against each asset; with none, nothing is checked.",
		}
	}
	return assets, nil
}

func writeTrace(w io.Writer, a asset.Asset) {
	fmt.Fprintf(w, "  Fixture asset: %s\n", a.ID)
	if len(a.Properties) > 0 {
		data, err := json.MarshalIndent(a.Properties, "  ", "  ")
		if err != nil {
			fmt.Fprintf(w, "  Properties: <marshal failed: %v>\n", err)
			return
		}
		fmt.Fprintf(w, "  Properties: %s\n", data)
	}
}
