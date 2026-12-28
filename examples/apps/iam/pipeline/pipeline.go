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

// queries is the SQL that fills the first four tables and compares two
// databases.
//
//go:embed iam_user.sql iam_role.sql iam_group.sql iam_policy.sql compare.sql
var queries embed.FS

// Run finds one AWS account's privilege-escalation paths and saves them in one
// SQLite file at dbPath. An error in a step starts with the name of that step.
func Run(ctx context.Context, s utils.Settings, conn utils.Connection, dbPath string) ([]stave.Finding, error) {
	// The file gets its name last: if the program is killed, no half-filled
	// database can pass for a result.
	partial := dbPath + ".partial"
	if err := os.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	defer os.Remove(partial) // after a failure; after the rename there is none

	// 1. Collect: Steampipe reads IAM into SQLite.
	db, collector, err := utils.Collect(ctx, conn, s.Steampipe, partial, schema, queries)
	if err != nil {
		return nil, fmt.Errorf("collect: %w", err)
	}
	findings, err := analyze(ctx, db, s, conn.Account, collector)
	if err := errors.Join(err, db.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(partial, dbPath); err != nil {
		return nil, err
	}
	return findings, nil
}

// analyze is every step after collect, on the snapshot in db.
func analyze(ctx context.Context, db *sql.DB, s utils.Settings, account, collector string) ([]stave.Finding, error) {
	// 2. Validate collected: is there something to judge, from the right
	// account, and does it match transform's input contract, CapturedIAM?
	if err := utils.ValidateCollected(ctx, db, account); err != nil {
		return nil, fmt.Errorf("validate collected: %w", err)
	}

	// 3. Transform: decide which escalation paths are open to whom.
	snap, obs, err := transform(ctx, db, collector)
	if err != nil {
		return nil, fmt.Errorf("transform: %w", err)
	}

	// 4. Validate transformed: does the answer match transform's output
	// contract, IamSnapshot?
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return nil, fmt.Errorf("validate transformed: %w", err)
	}

	// 5. Apply: Stave's controls judge the bytes just validated. Save the
	// findings, and their evidence, beside the raw rows.
	assessment, err := apply(ctx, obs, s.ControlPrefix)
	if err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}
	if err := utils.SaveFindings(ctx, db, snap, obs, assessment.Findings); err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}

	// 6. Remediate: get the commands that fix each finding, or the reason there
	// is no safe one. It never runs a command: an engineer reads them first.
	fixes, err := remediation.Remediate(ctx, db, assessment.Findings)
	if err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	if err := utils.SaveFixes(ctx, db, fixes); err != nil {
		return nil, fmt.Errorf("remediate: %w", err)
	}
	return assessment.Findings, nil
}

// Compare writes to w what changed between the databases at before and after,
// and says whether every problem in before is gone and none is new.
func Compare(ctx context.Context, w io.Writer, before, after string) (fixed bool, err error) {
	return utils.PrintChanges(ctx, w, queries, before, after)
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
	// SkipChains: this app has no table or screen for attack chains, so any that
	// Stave found would be lost without a word.
	assessment, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), ControlIDPrefix: controlPrefix, SkipChains: true})
	if err != nil {
		return nil, err
	}
	if err := utils.CheckDecided(assessment); err != nil {
		return nil, err
	}
	return assessment, nil
}
