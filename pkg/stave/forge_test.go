package stave_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// The Forge* functions are called by stave-forge, which lives outside
// this repository. These tests are their in-repo callers.

const forgeACM = "../../testdata/e2e/e2e-forge-acm-cert-expiry-"

var (
	forgeControl = forgeACM + "fail/controls/CTL.ACM.CERT.EXPIRY.001.yaml"
	forgePass    = forgeACM + "pass/observations/2026-01-11T000000Z.json"
	forgeFail    = forgeACM + "fail/observations/2026-01-11T000000Z.json"
)

const (
	forgeAssetType = "aws_acm_certificate"
	forgeField     = "properties.certificate.imported_near_expiry"
)

func mustContain(t *testing.T, what string, out []byte, want string) {
	t.Helper()
	if !strings.Contains(string(out), want) {
		t.Fatalf("%s: want %q in output:\n%s", what, want, out)
	}
}

func TestForgeSnapshotHelpers(t *testing.T) {
	count, loaded, err := stave.ForgeSnapshotAssetCount(forgeFail)
	if err != nil || !loaded || count == 0 {
		t.Fatalf("ForgeSnapshotAssetCount = %d, %v, %v; want assets", count, loaded, err)
	}
	types, err := stave.ForgeSnapshotAssetTypes(forgeFail)
	if err != nil || len(types) == 0 || types[0] != forgeAssetType {
		t.Fatalf("ForgeSnapshotAssetTypes = %v, %v; want [%s]", types, err, forgeAssetType)
	}
	out, err := stave.ForgePaths(forgeFail, forgeAssetType, "near_expiry")
	if err != nil {
		t.Fatalf("ForgePaths: %v", err)
	}
	mustContain(t, "ForgePaths", out, "imported_near_expiry")
}

func TestForgePreviews(t *testing.T) {
	out, err := stave.ForgePreview(forgeFail, forgeAssetType, forgeField, "eq", "true", "")
	if err != nil {
		t.Fatalf("ForgePreview: %v", err)
	}
	mustContain(t, "ForgePreview", out, "FAIL")
	out, err = stave.ForgeLivePreview(forgeFail, forgeAssetType, forgeField, "eq", "true")
	if err != nil {
		t.Fatalf("ForgeLivePreview: %v", err)
	}
	mustContain(t, "ForgeLivePreview", out, "FAIL")
}

func TestForgeLintAndTest(t *testing.T) {
	if out, err := stave.ForgeLintWithFormat(forgeControl, false, false, "text"); err != nil {
		t.Fatalf("ForgeLintWithFormat: %v\n%s", err, out)
	}
	out, err := stave.ForgeTest(forgeControl, forgePass, forgeFail, "", false)
	if err != nil {
		t.Fatalf("ForgeTest: %v\n%s", err, out)
	}
	mustContain(t, "ForgeTest", out, "2/2 assertions passed")
}

func TestForgeChainLint(t *testing.T) {
	out, err := stave.ForgeChainLint("../../internal/chains/acm_expiring_cert_unrecorded.yaml", "../../internal/controls")
	if err != nil {
		t.Fatalf("ForgeChainLint: %v\n%s", err, out)
	}
}

func TestForgeScaffold(t *testing.T) {
	dir := t.TempDir()
	if out, err := stave.ForgeScaffold(forgeControl, forgeFail, dir); err != nil {
		t.Fatalf("ForgeScaffold: %v\n%s", err, out)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("ForgeScaffold wrote nothing to %s (%v)", dir, err)
	}
}

func TestForgeGenerateThenValidate(t *testing.T) {
	// ForgeGenerate only writes under the working directory.
	t.Chdir(t.TempDir())
	dir := "out"
	err := stave.ForgeGenerate(stave.ForgeGenerateConfig{
		ID:          "CTL.S3.FORGE.TEST.001",
		Name:        "Forge API test control",
		Field:       "properties.storage.public",
		Remediation: "Block public access on the bucket.",
		OutDir:      dir,
	})
	if err != nil {
		t.Fatalf("ForgeGenerate: %v", err)
	}
	out, err := stave.ForgeValidateGenerated("CTL.S3.FORGE.TEST.001", dir)
	if err != nil {
		t.Fatalf("ForgeValidateGenerated: %v\n%s", err, out)
	}
	if _, err := stave.ForgeValidateGenerated("CTL.S3.MISSING.001", filepath.Join(dir, "none")); err == nil {
		t.Fatal("ForgeValidateGenerated: want an error for a missing control")
	}
}
