// Command privesc-demo captures IAM from the AWS Emulator with Steampipe into
// one SQLite file, transforms it to obs.v0.1 and evaluates it in memory with
// Stave. Demo only: it refuses any endpoint that is not on loopback and any
// snapshot that is not from the emulator's account.
//
//	privesc-demo run      [snapshot.db]   capture, transform, evaluate
//	privesc-demo capture  [snapshot.db]   Steampipe and the emulator only
//	privesc-demo evaluate [snapshot.db]   no AWS, no Steampipe
//	privesc-demo record <snapshot.db> <evidence.db>
//	                                      copy the capture and record its obs.v0.1 snapshot
//	privesc-demo verify <evidence.db>     derive the snapshot again and compare bytes
//
// Capture reads AWS_ENDPOINT_URL (required), AWS_SHARED_CREDENTIALS_FILE,
// AWS_CA_BUNDLE and PRIVESC_EXTENSION (the Steampipe AWS SQLite extension).
// Exit status: 0 done, 1 evaluation failed, 2 refused, capture failed or bad
// input (record and verify), 4 internal error (record and verify).
package main

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/sufield/stave/pkg/stave"

	"github.com/sufield/stave/examples/apps/privesc/contract"
	"github.com/sufield/stave/examples/apps/privesc/demo/steampipe"
	"github.com/sufield/transform"
	"github.com/sufield/transform/iam"
)

func main() {
	os.Exit(Main(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// Main runs one command and returns the exit status.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 3 && args[0] == "record":
		return record(ctx, args[1], args[2], stdout, stderr)
	case len(args) == 2 && args[0] == "verify":
		return verify(ctx, args[1], stdout, stderr)
	case len(args) == 0 || len(args) > 2 || args[0] == "record" || args[0] == "verify":
		fmt.Fprintln(stderr, "usage: privesc-demo run|capture|evaluate [snapshot.db]")
		fmt.Fprintln(stderr, "       privesc-demo record <snapshot.db> <evidence.db>")
		fmt.Fprintln(stderr, "       privesc-demo verify <evidence.db>")
		return 2
	}
	db := "snapshot.db"
	if len(args) == 2 {
		db = args[1]
	}
	switch args[0] {
	case "capture":
		return capture(ctx, db, stderr)
	case "evaluate":
		return evaluate(ctx, db, stdout, stderr)
	case "run":
		if code := capture(ctx, db, stderr); code != 0 {
			return code
		}
		return evaluate(ctx, db, stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	return 2
}

func capture(ctx context.Context, db string, stderr io.Writer) int {
	cfg := steampipe.Config{
		Endpoint:        os.Getenv("AWS_ENDPOINT_URL"),
		CredentialsFile: os.Getenv("AWS_SHARED_CREDENTIALS_FILE"),
		CABundle:        os.Getenv("AWS_CA_BUNDLE"),
		Extension:       os.Getenv("PRIVESC_EXTENSION"),
	}
	// Check the config before anything else, so a wrong setup stops here
	// and Steampipe never falls back to real AWS credentials.
	if err := steampipe.CheckConfig(cfg); err != nil {
		return fail(stderr, "refused", err, 2)
	}
	if err := steampipe.Capture(ctx, cfg, db); err != nil {
		return fail(stderr, "capture failed", err, 2)
	}
	fmt.Fprintln(stderr, "captured", db)
	return 0
}

// fail reports err and returns its exit code: a broken contract's (2 for
// input, 4 for output, with the ContractError JSON), else def.
func fail(stderr io.Writer, what string, err error, def int) int {
	fmt.Fprintln(stderr, what+":", err)
	if b, ok := contract.JSON(err); ok {
		fmt.Fprintln(stderr, string(b))
		return transform.ExitCode(err)
	}
	return def
}

func evaluate(ctx context.Context, path string, stdout, stderr io.Writer) int {
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	// collected_by is not written: Stave's observation schema rejects
	// generated_by.collected_by (bugs.md #1), so the transform has no option for it.
	snap, obs, err := contract.Transform(ctx, db, iam.Options{})
	if err != nil {
		return fail(stderr, "transform", err, 1)
	}
	if snap.AccountID != steampipe.EmulatorAccount {
		fmt.Fprintf(stderr, "refused: snapshot account %q is not the emulator's %s\n", snap.AccountID, steampipe.EmulatorAccount)
		return 2
	}
	at, err := time.Parse(time.RFC3339, snap.CapturedAt)
	if err != nil {
		fmt.Fprintln(stderr, "captured_at:", err)
		return 1
	}
	found, err := findings(ctx, obs, at)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	report(stdout, snap, found)
	return 0
}

// findings evaluates the obs.v0.1 bytes with Stave's escalation controls
// and the app's own. Stave gets the exact bytes the IamSnapshot contract checked.
func findings(ctx context.Context, obs []byte, at time.Time) ([]stave.Finding, error) {
	result, err := stave.Apply(ctx, stave.Config{
		Snapshot:        bytes.NewReader(obs),
		EvalTime:        at,
		ControlIDPrefix: "CTL.IAM.ESCALATE.",
		SkipChains:      true,
	})
	if err != nil {
		return nil, fmt.Errorf("stave: %w", err)
	}
	local, err := applyLocal(ctx, obs, at)
	if err != nil {
		return nil, fmt.Errorf("stave, app controls: %w", err)
	}
	return append(result.Findings, local...), nil
}

// localControls are paths Stave's catalog has no control for (iam-015,
// iam-018). ControlsDir replaces the catalog rather than adding to it, so
// they run in a second Apply over the same snapshot.
//
//go:embed controls/*.yaml
var localControls embed.FS

func applyLocal(ctx context.Context, obs []byte, at time.Time) ([]stave.Finding, error) {
	dir, err := os.MkdirTemp("", "privesc-controls-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	files, _ := fs.Glob(localControls, "controls/*.yaml")
	for _, f := range files {
		b, _ := localControls.ReadFile(f)
		if err := os.WriteFile(filepath.Join(dir, path.Base(f)), b, 0o600); err != nil {
			return nil, err
		}
	}
	res, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), EvalTime: at, ControlsDir: dir, SkipChains: true})
	if err != nil {
		return nil, err
	}
	return res.Findings, nil
}

// report prints each finding with the evidence the transform recorded for
// it. Stave does not copy extra fields into findings, so the join is by
// asset and the control's field.
func report(w io.Writer, snap *iam.Snapshot, findings []stave.Finding) {
	fields := map[string]string{} // control ID -> escalation field
	paths, _ := iam.Paths()
	for _, p := range paths {
		fields[p.Control] = p.Field
		if p.Also != nil {
			f := p.Field
			if p.Also.Field != "" {
				f = p.Also.Field
			}
			fields[p.Also.Control] = f
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].AssetID != findings[j].AssetID {
			return findings[i].AssetID < findings[j].AssetID
		}
		return findings[i].ControlID < findings[j].ControlID
	})
	for _, f := range findings {
		fmt.Fprintf(w, "%s %s\n", f.AssetID, f.ControlID)
		for _, g := range snap.Evidence(string(f.AssetID), fields[string(f.ControlID)]) {
			line := fmt.Sprintf("    %s via %s statement %s", g.Action, g.Policy, g.Statement)
			if len(g.Targets) > 0 {
				line += fmt.Sprintf(", reaches %d", len(g.Targets))
			}
			if g.Latent != "" {
				line += ", latent: " + g.Latent
			}
			if len(g.UndecidedConditions) > 0 {
				line += ", undecided: " + strings.Join(g.UndecidedConditions, " ")
			}
			fmt.Fprintln(w, line)
		}
	}
	fmt.Fprintf(w, "%d findings\n", len(findings))
	if admins := snap.Admins(); len(admins) > 0 {
		fmt.Fprintf(w, "already admin, not escalation findings: %s\n", strings.Join(admins, " "))
	}
}
