// Package pipeline finds the ways an IAM user or role can become account
// admin. make demo, make verify and make check-labs all run it.
package pipeline

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"

	remediation "github.com/sufield/remediation/iam"
	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/iam"

	"github.com/sufield/stave/examples/apps/iam/utils"
)

// schema is the tables and views of each database.
//
//go:embed schema.sql
var schema string

// Queries is the SQL that fills the first four tables and compares two
// databases.
//
//go:embed iam_user.sql iam_role.sql iam_group.sql iam_policy.sql compare.sql
var Queries embed.FS

// Run finds one AWS account's privilege-escalation paths and saves
// them in one SQLite file: collect -> preprocess -> transform -> apply ->
// findings -> remediate, with transform's published contracts checked on both
// sides of transform. Every error starts with its stage's name, and a failure leaves
// no database file: a half-filled one could read as "0 paths".
func Run(ctx context.Context, s utils.Settings, conn utils.Connection, dbPath string) (_ []stave.Finding, err error) {
	// 1. Collect: Steampipe reads IAM into SQLite. On failure Collect has
	// already removed the file.
	db, collector, err := utils.Collect(ctx, conn, s.Steampipe, dbPath, schema, Queries)
	if err != nil {
		return nil, fmt.Errorf("collect: %w", err)
	}
	defer func() {
		if err = errors.Join(err, db.Close()); err != nil {
			err = errors.Join(err, os.Remove(dbPath))
		}
	}()

	// 2. Preprocess: make the rows complete and ready for transform.
	if err := utils.Preprocess(ctx, db, conn, s.Steampipe.Version); err != nil {
		return nil, fmt.Errorf("preprocess: %w", err)
	}

	//    Do the rows match transform's input contract, CapturedIAM?
	if err := utils.ValidateCollected(ctx, db); err != nil {
		return nil, err
	}

	// 3. Transform: decide which escalation paths are open to whom.
	snap, obs, err := transform(ctx, db, collector)
	if err != nil {
		return nil, fmt.Errorf("transform: %w", err)
	}
	//    Does its answer match transform's output contract, IamSnapshot?
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return nil, err
	}

	// 4. Apply: Stave's controls judge the bytes just validated.
	assessment, err := apply(ctx, obs, s.ControlPrefix)
	if err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}

	// 5. Findings: save them, and their evidence, beside the raw rows.
	if err := utils.SaveFindings(ctx, db, snap, obs, assessment.Findings); err != nil {
		return nil, fmt.Errorf("findings: %w", err)
	}

	// 6. Remediate: get the commands that fix each finding.
	fixes, err := remediate(ctx, db, snap, assessment.Findings)
	if err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	if err := utils.SaveFixes(ctx, db, fixes); err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	return assessment.Findings, nil
}

// transform reads the collected rows and decides which escalation paths
// are open to whom. It returns the answer and its contract JSON.
func transform(ctx context.Context, db *sql.DB, collector string) (*iam.Snapshot, []byte, error) {
	snap, err := iam.Transform(ctx, db, iam.Options{CollectedBy: collector})
	if err != nil {
		return nil, nil, err
	}
	r, err := snap.Reader()
	if err != nil {
		return nil, nil, err
	}
	obs, err := io.ReadAll(r)
	return snap, obs, err
}

// apply gives Stave the contract JSON obs and judges it with the controls
// under controlPrefix. An assessment that could not decide everything is an
// error.
func apply(ctx context.Context, obs []byte, controlPrefix string) (*stave.Assessment, error) {
	assessment, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), ControlIDPrefix: controlPrefix, SkipChains: true})
	if err != nil {
		return nil, err
	}
	return assessment, utils.CheckDecided(assessment)
}

// remediate gets the commands that fix each finding, or the reason there is
// no safe one. It never runs a command: an engineer reads them first.
func remediate(ctx context.Context, db *sql.DB, snap *iam.Snapshot, findings []stave.Finding) ([]utils.Fix, error) {
	grants, err := snap.Grants()
	if err != nil {
		return nil, err
	}
	var fixes []utils.Fix
	for _, f := range findings {
		principal, control := string(f.AssetID), string(f.ControlID)
		var mine []iam.ControlGrant
		for _, g := range grants {
			if g.AssetID == principal && g.Control == control {
				mine = append(mine, g)
			}
		}
		fix, err := remediation.Remediate(ctx, db, mine)
		fix.Principal, fix.Control = principal, control // empty when there is no fix
		noFix := ""
		if no := (*remediation.NoFixError)(nil); errors.As(err, &no) {
			noFix, fix.Details = no.Text, no.Details
		} else if err != nil {
			return nil, fmt.Errorf("%s %s: %w", principal, control, err)
		}
		fixes = append(fixes, utils.Fix{Fix: fix, NoFix: noFix})
	}
	return fixes, nil
}
