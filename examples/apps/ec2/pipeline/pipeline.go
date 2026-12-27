// Package pipeline finds public instances that still allow IMDSv1. make demo
// and make verify both run it.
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
	"slices"

	remediation "github.com/sufield/remediation/ec2"
	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/ec2"

	"github.com/sufield/stave/examples/apps/ec2/utils"
)

// schema is the tables and views of each database.
//
//go:embed schema.sql
var schema string

// Queries is the SQL that fills the first table and compares two databases.
//
//go:embed ec2_instance.sql compare.sql
var Queries embed.FS

// Run finds one AWS account's public instances that still allow
// IMDSv1 and saves them in one SQLite file: collect -> preprocess ->
// transform -> apply -> findings -> remediate, with transform's published
// contracts checked on both sides of transform. It returns the attack chains.
// Every error starts with its stage's name, and a failure leaves no database
// file: a half-filled one could read as "no findings".
func Run(ctx context.Context, s utils.Settings, conn utils.Connection, dbPath string) (_ []stave.ChainFinding, err error) {
	// 1. Collect: Steampipe reads EC2 into SQLite. On failure Collect has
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

	// 2. Preprocess: record the snapshot's source, and refuse an empty one.
	if err := utils.Preprocess(ctx, db, conn, s.Steampipe.Version); err != nil {
		return nil, fmt.Errorf("preprocess: %w", err)
	}

	//    Do the rows match transform's input contract, CapturedEC2?
	if err := utils.ValidateCollected(ctx, db); err != nil {
		return nil, err
	}

	// 3. Transform: decide which instances are public, and which allow IMDSv1.
	obs, err := transform(ctx, db, collector)
	if err != nil {
		return nil, fmt.Errorf("transform: %w", err)
	}
	//    Does its answer match transform's output contract, Ec2Snapshot?
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return nil, err
	}

	// 4. Apply: Stave's controls judge the bytes just validated.
	assessment, err := apply(ctx, obs, s.ControlPrefix, s.Controls)
	if err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}

	// 5. Findings: save them, and the chains they form, beside the raw rows.
	if err := utils.SaveFindings(ctx, db, obs, assessment, s.Controls); err != nil {
		return nil, fmt.Errorf("findings: %w", err)
	}

	// 6. Remediate: get the commands that fix each finding.
	fixes, err := remediate(ctx, db, assessment.Findings, s.Controls)
	if err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	if err := utils.SaveFixes(ctx, db, fixes); err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	return assessment.ChainFindings, nil
}

// transform reads the collected rows and decides, for each instance, whether
// it has a public IP and whether IMDSv1 can be used on it. It returns the
// answer as contract JSON.
func transform(ctx context.Context, db *sql.DB, collector string) ([]byte, error) {
	snap, err := ec2.Transform(ctx, db, ec2.Options{CollectedBy: collector})
	if err != nil {
		return nil, err
	}
	r, err := snap.Reader()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// apply gives Stave the contract JSON obs and judges it with the controls
// under controlPrefix and the built-in chains. An assessment that could not
// decide each of controls on every instance is an error.
func apply(ctx context.Context, obs []byte, controlPrefix string, controls []string) (*stave.Assessment, error) {
	assessment, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), ControlIDPrefix: controlPrefix})
	if err != nil {
		return nil, err
	}
	return assessment, utils.CheckDecided(assessment, controls)
}

// remediate gets the commands that fix each finding of controls, or the
// reason there is no safe one. It never runs a command: an engineer reads
// them first.
func remediate(ctx context.Context, db *sql.DB, findings []stave.Finding, controls []string) ([]utils.Fix, error) {
	var fixes []utils.Fix
	for _, f := range findings {
		instance, control := string(f.AssetID), string(f.ControlID)
		if !slices.Contains(controls, control) {
			continue
		}
		fix, err := remediation.Remediate(ctx, db, instance, control)
		fix.Instance, fix.Control = instance, control // empty when there is no fix
		noFix := ""
		if no := (*remediation.NoFixError)(nil); errors.As(err, &no) {
			noFix, fix.Details = no.Text, no.Details
		} else if err != nil {
			return nil, fmt.Errorf("%s %s: %w", instance, control, err)
		}
		fixes = append(fixes, utils.Fix{Fix: fix, NoFix: noFix})
	}
	return fixes, nil
}
