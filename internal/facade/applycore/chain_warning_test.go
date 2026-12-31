package applycore

import (
	"bytes"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/controlset"
	"github.com/sufield/stave/internal/chains"
	"github.com/sufield/stave/internal/controls"
	"github.com/sufield/stave/internal/tools/casecontrols"
)

const orphanWarning = "chain references non-existent control — will never fire for this ID"

// chainWarnings runs in against the ghostref observations and returns the
// logged warnings about chains.
func chainWarnings(t *testing.T, in Inputs) []string {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	in.SnapshotsDir = fixtureGhostref + "/observations"
	in.EvalTime = time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)
	if _, err := Run(context.Background(), in); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var out []string
	for line := range strings.Lines(buf.String()) {
		if strings.Contains(line, "will never fire for this ID") {
			out = append(out, line)
		}
	}
	return out
}

// TestRun_OrphanedChainWarning: a control that a filter left out exists, so
// only a chain that names a control nobody loaded gets the warning.
func TestRun_OrphanedChainWarning(t *testing.T) {
	const missing = "CTL.EC2.DOES.NOT.EXIST.001"
	// The built-in chains plus one that names a control nobody loaded.
	dir := t.TempDir()
	if err := os.CopyFS(dir, chains.FS); err != nil {
		t.Fatal(err)
	}
	chain := `id: test_orphan
name: Test orphan
description: Names one real control and one that does not exist.
controls:
  - CTL.EC2.IMDSV2.001
  - ` + missing + `
escalation_threshold: 2
compound_severity: high
`
	if err := os.WriteFile(filepath.Join(dir, "test_orphan.yaml"), []byte(chain), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, in := range map[string]Inputs{
		"no filter":          {},
		"ControlIDPrefix":    {ControlIDPrefix: "CTL.EC2."},
		"ControlIDAllowlist": {ControlIDAllowlist: []string{"CTL.EC2.PUBLIC.001"}},
		// Built-in controls without a status are active, so this drops them.
		"ExcludeLifecycle":   {ExcludeLifecycle: []string{"active"}},
		"--exclude-controls": {Controls: controlset.New(nil, []string{"CTL.EC2.IMDSV2.001"})},
	} {
		t.Run(name, func(t *testing.T) {
			in.ChainSources = []string{dir}
			got := chainWarnings(t, in)
			if len(got) != 1 || !strings.Contains(got[0], "control="+missing) {
				t.Errorf("got %d warnings, want only the one naming %s", len(got), missing)
			}
		})
	}
}

// TestRun_BuiltinControlsNotLoaded covers a controls directory that replaces
// the built-in catalog: the built-in controls exist but are not loaded.
func TestRun_BuiltinControlsNotLoaded(t *testing.T) {
	const (
		builtin = "CTL.EC2.IMDSV2.001"
		missing = "CTL.EC2.DOES.NOT.EXIST.001"
	)
	ownDir := casecontrols.Dir(t, "../../..", "e2e-forge-iam-policy-ghostref-pass")
	own := controlset.Dir(ownDir)

	t.Run("built-in chains", func(t *testing.T) {
		if got := chainWarnings(t, Inputs{Controls: own}); len(got) != 0 {
			t.Errorf("%d warnings, want 0; first: %s", len(got), got[0])
		}
	})

	chain := `id: test_own
description: The user's own chain.
controls:
  - CTL.IAM.POLICY.GHOSTREF.001
  - ` + builtin + `
  - ` + missing + `
escalation_threshold: 2
compound_severity: high
`
	chainsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(chainsDir, "test_own.yaml"), []byte(chain), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("own chain", func(t *testing.T) {
		got := chainWarnings(t, Inputs{Controls: own, ChainSources: []string{chainsDir}})
		if len(got) != 2 {
			t.Fatalf("got %q, want one warning for each of %s and %s", got, builtin, missing)
		}
		for _, want := range []string{"built-in control that was not loaded", "control=" + builtin, "ControlSources"} {
			if !strings.Contains(got[0], want) {
				t.Errorf("warning %q lacks %q", got[0], want)
			}
		}
		if !strings.Contains(got[1], orphanWarning) || !strings.Contains(got[1], "control="+missing) {
			t.Errorf("got %q, want the unchanged warning for %s", got[1], missing)
		}
	})

	// Beside the built-in chains, only the user's chain gets the warnings.
	t.Run("own chain and built-in chains", func(t *testing.T) {
		got := chainWarnings(t, Inputs{Controls: own, ChainSources: []string{controlset.Builtin, chainsDir}})
		if len(got) != 2 || !strings.Contains(got[0], "control="+builtin) || !strings.Contains(got[1], "control="+missing) {
			t.Errorf("got %d warnings, want one for each of %s and %s", len(got), builtin, missing)
		}
	})

	// The fix that the warning gives must work.
	t.Run("own chain after the fix", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(ownDir)); err != nil {
			t.Fatal(err)
		}
		data, err := fs.ReadFile(controls.FS, "ec2/network/"+builtin+".yaml")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, builtin+".yaml"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		got := chainWarnings(t, Inputs{Controls: controlset.Dir(dir), ChainSources: []string{chainsDir}})
		if len(got) != 1 || !strings.Contains(got[0], "control="+missing) {
			t.Errorf("got %q, want only the warning for %s", got, missing)
		}
	})
}
