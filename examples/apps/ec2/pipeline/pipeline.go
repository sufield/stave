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

// queries is the SQL that fills the first table and compares two databases.
//
//go:embed ec2_instance.sql compare.sql
var queries embed.FS

// Run finds one AWS account's public instances that still allow IMDSv1, saves
// them in one SQLite file at dbPath, and returns the attack chains. An error in
// a step starts with the name of that step.
func Run(ctx context.Context, s utils.Settings, conn utils.Connection, dbPath string) ([]stave.ChainFinding, error) {
	// The file gets its name last: if the program is killed, no half-filled
	// database can pass for a result.
	partial := dbPath + ".partial"
	if err := os.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	defer os.Remove(partial) // after a failure; after the rename there is none

	// 1. Collect: Steampipe reads EC2 into SQLite.
	db, collector, err := utils.Collect(ctx, conn, s.Steampipe, partial, schema, queries)
	if err != nil {
		return nil, fmt.Errorf("collect: %w", err)
	}
	chains, err := analyze(ctx, db, s, conn.Account, collector)
	if err := errors.Join(err, db.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(partial, dbPath); err != nil {
		return nil, err
	}
	return chains, nil
}

// analyze is every step after collect, on the snapshot in db.
func analyze(ctx context.Context, db *sql.DB, s utils.Settings, account, collector string) ([]stave.ChainFinding, error) {
	// 2. Validate collected: is there something to judge, from the right
	// account, and does it match transform's input contract, CapturedEC2?
	if err := utils.ValidateCollected(ctx, db, account); err != nil {
		return nil, fmt.Errorf("validate collected: %w", err)
	}

	// 3. Transform: decide which instances are public, and which allow IMDSv1.
	obs, err := transform(ctx, db, collector)
	if err != nil {
		return nil, fmt.Errorf("transform: %w", err)
	}

	// 4. Validate transformed: does the answer match transform's output
	// contract, Ec2Snapshot?
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return nil, fmt.Errorf("validate transformed: %w", err)
	}

	// 5. Apply: Stave's controls judge the bytes just validated. Save the
	// findings, and the chains they form, beside the raw rows.
	assessment, err := apply(ctx, obs, s.ControlPrefix, s.Controls)
	if err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}
	if err := utils.SaveFindings(ctx, db, obs, assessment, s.Controls); err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}

	// 6. Remediate: get the commands that fix each finding of s.Controls, or the
	// reason there is no safe one. It never runs a command: an engineer reads
	// them first.
	checked := slices.DeleteFunc(assessment.Findings, func(f stave.Finding) bool {
		return !slices.Contains(s.Controls, string(f.ControlID))
	})
	fixes, err := remediation.Remediate(ctx, db, checked)
	if err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	if err := utils.SaveFixes(ctx, db, fixes); err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	return assessment.ChainFindings, nil
}

// Compare writes to w what changed between the databases at before and after,
// and says whether no server is NOT FIXED.
func Compare(ctx context.Context, w io.Writer, before, after string) (fixed bool, err error) {
	return utils.PrintChanges(ctx, w, queries, before, after)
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
