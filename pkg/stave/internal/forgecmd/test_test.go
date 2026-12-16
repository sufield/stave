package forgecmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/contracts"
)

// The ACM fixture pair is obs.v0.1 snapshots, the shape ForgeGenerate writes.
const acmFixtures = "../../../../testdata/e2e/e2e-forge-acm-cert-expiry-"

func acmPaths() (control, pass, fail string) {
	return acmFixtures + "fail/controls/CTL.ACM.CERT.EXPIRY.001.yaml",
		acmFixtures + "pass/observations/2026-01-11T000000Z.json",
		acmFixtures + "fail/observations/2026-01-11T000000Z.json"
}

func TestForgeTest_ReadsSnapshotFixtures(t *testing.T) {
	control, pass, fail := acmPaths()
	out, err := Test(control, pass, fail, "", false)
	if err != nil {
		t.Fatalf("Test: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "2/2 assertions passed") {
		t.Fatalf("want 2/2 assertions passed, got:\n%s", out)
	}
}

func TestForgeTest_SwappedFixturesFail(t *testing.T) {
	control, pass, fail := acmPaths()
	out, err := Test(control, fail, pass, "", false)
	if err == nil {
		t.Fatalf("swapped --pass and --fail must fail:\n%s", out)
	}
	if !strings.Contains(string(out), "0/2 assertions passed") {
		t.Fatalf("want 0/2 assertions passed, got:\n%s", out)
	}
}

func TestForgeTest_ZeroAssertionsFailWithFix(t *testing.T) {
	control, _, _ := acmPaths()
	_, err := Test(control, "", "", "", false)
	var fe *contracts.FixableError
	if !errors.As(err, &fe) || !strings.Contains(fe.Fix, `"assets"`) {
		t.Fatalf("zero assertions must fail with a fix naming the fixture shapes, got %v", err)
	}

	empty := filepath.Join(t.TempDir(), "empty.json")
	if werr := os.WriteFile(empty, []byte(`{"schema_version":"obs.v0.1","assets":[]}`), 0o600); werr != nil {
		t.Fatal(werr)
	}
	_, err = Test(control, empty, "", "", false)
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "has no assets") {
		t.Fatalf("a fixture with no assets must fail with a fix, got %v", err)
	}
}
