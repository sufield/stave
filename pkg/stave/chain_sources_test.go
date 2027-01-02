package stave_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

const goldenPath = "../../testdata/e2e/e2e-s3-golden-path/observations"

// A chain folder that gives no chains is an error, never a run with the
// built-in chains.
func TestChainFolder_NoChains(t *testing.T) {
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "README.md"), []byte("no chains"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(empty, "missing")
	for folder, says := range map[string]string{empty: "has no chains", missing: "does not exist"} {
		_, err := stave.Apply(t.Context(), stave.Config{SnapshotsDir: goldenPath, ChainsDir: folder, EvalTime: sourcesTime})
		requireChainFolderError(t, err, folder, says)
	}
}

func requireChainFolderError(t *testing.T, err error, folder, says string) {
	t.Helper()
	var fixable *stave.FixableError
	if !errors.As(err, &fixable) {
		t.Errorf("%s: %v, want a FixableError", says, err)
		return
	}
	for _, want := range []string{"chain folder " + folder + " " + says, "expected .yaml files that each define a chain"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %q", err, want)
		}
	}
}

// chainFolder is a folder with one chain, which two built-in controls complete
// on goldenPath.
func chainFolder(t *testing.T, id string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "own.yaml"), []byte(`id: `+id+`
name: Test chain
description: Test chain.
controls: [CTL.S3.PUBLIC.001, CTL.S3.CONTROLS.001]
escalation_threshold: 2
compound_severity: critical
`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A user's chain and the built-in ones fire in one run, also when the report
// comes from a cache that holds the reports of other sources.
func TestChainSources_Apply(t *testing.T) {
	builtin := []string{"classified_data_unprotected_storage", "public_phi_exposure"}
	own, other := chainFolder(t, "acme_public"), chainFolder(t, "zeta_public")
	cache := t.TempDir()
	for range 2 { // the second time from the cache
		for _, tc := range []struct{ sources, want []string }{
			{nil, builtin},
			{[]string{stave.Builtin}, builtin},
			{[]string{own}, []string{"acme_public"}},
			{[]string{stave.Builtin, own}, append([]string{"acme_public"}, builtin...)},
			{[]string{other, stave.Builtin}, append([]string{"zeta_public"}, builtin...)},
			{[]string{own, other}, []string{"acme_public", "zeta_public"}},
		} {
			a, err := stave.Apply(t.Context(), stave.Config{
				SnapshotsDir: goldenPath, ChainSources: tc.sources, EvalTime: sourcesTime, CacheDir: cache,
			})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range a.ChainFindings {
				got = append(got, string(c.ChainID))
			}
			slices.Sort(got)
			slices.Sort(tc.want)
			if !slices.Equal(got, tc.want) {
				t.Errorf("%q: chains %q, want %q", tc.sources, got, tc.want)
			}
		}
	}
	// No sources and Builtin are one run, so there are five reports.
	if n := len(filesIn(t, cache)); n != 5 {
		t.Errorf("%d cached reports, want 5", n)
	}
}

func TestChainSources_Errors(t *testing.T) {
	own := chainFolder(t, "acme_public")
	apply := func(cfg stave.Config) error {
		cfg.SnapshotsDir = goldenPath
		_, err := stave.Apply(t.Context(), cfg)
		return err
	}
	for name, tc := range map[string]struct {
		cfg  stave.Config
		want string
	}{
		"both fields":             {stave.Config{ChainsDir: own, ChainSources: []string{stave.Builtin}}, "ChainSources and ChainsDir are both set"},
		"no chains wanted":        {stave.Config{SkipChains: true, ChainSources: []string{own}}, "ChainSources and SkipChains are both set"},
		"built-in ID reused":      {stave.Config{ChainSources: []string{stave.Builtin, chainFolder(t, "public_phi_exposure")}}, "chain public_phi_exposure is in both builtin and "},
		"two folders share an ID": {stave.Config{ChainSources: []string{own, chainFolder(t, "acme_public")}}, "chain acme_public is in both " + own + " and "},
	} {
		err := apply(tc.cfg)
		var fixable *stave.FixableError
		if !errors.As(err, &fixable) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a FixableError with %q", name, err, tc.want)
			continue
		}
		if fixable.Fix == "" || strings.Contains(err.Error()+fixable.Fix+fixable.Reason, "--") {
			t.Errorf("%s: no fix, or one that names a command line flag: %q", name, fixable.Fix)
		}
	}
	empty := t.TempDir()
	missing := filepath.Join(empty, "missing")
	for folder, says := range map[string]string{empty: "has no chains", missing: "does not exist"} {
		requireChainFolderError(t, apply(stave.Config{ChainSources: []string{stave.Builtin, folder}}), folder, says)
	}
	broken := chainFolder(t, "acme_public")
	if err := os.WriteFile(filepath.Join(broken, "broken.yaml"), []byte("id: [broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]stave.Config{"ChainsDir": {ChainsDir: broken}, "ChainSources": {ChainSources: []string{stave.Builtin, broken}}} {
		if err := apply(cfg); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
			t.Errorf("%s with a broken file: %v, want an error that names it", name, err)
		}
	}
}
