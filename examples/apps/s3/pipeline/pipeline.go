// Package pipeline finds S3 buckets that anyone on the internet can read or
// list. make demo and make verify both run it.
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

	remediation "github.com/sufield/remediation/s3"
	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/s3"

	"github.com/sufield/stave/examples/apps/s3/utils"
)

// schema is the tables and views of each database.
//
//go:embed schema.sql
var schema string

// queries is the SQL that fills the first table and compares two databases.
//
//go:embed s3_bucket.sql compare.sql
var queries embed.FS

// Result counts what a run found.
type Result struct {
	Problems  int // findings, each with a fix
	Unchecked int // buckets whose objects could be public on their own: not known
}

// Run finds one AWS account's buckets that anyone can read or list, and saves
// them in one SQLite file at dbPath. An error in a step starts with the name of
// that step.
func Run(ctx context.Context, s utils.Settings, conn utils.Connection, dbPath string) (Result, error) {
	// The file gets its name last: if the program is killed, no half-filled
	// database can pass for a result.
	partial := dbPath + ".partial"
	if err := os.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Result{}, err
	}
	defer os.Remove(partial) // after a failure; after the rename there is none

	// 1. Collect: Steampipe reads S3 into SQLite.
	db, collector, err := utils.Collect(ctx, conn, s.Steampipe, partial, schema, queries)
	if err != nil {
		return Result{}, fmt.Errorf("collect: %w", err)
	}
	result, err := analyze(ctx, db, s, conn.Account, collector)
	if err := errors.Join(err, db.Close()); err != nil {
		return Result{}, err
	}
	if err := os.Rename(partial, dbPath); err != nil {
		return Result{}, err
	}
	return result, nil
}

// analyze is every step after collect, on the snapshot in db.
func analyze(ctx context.Context, db *sql.DB, s utils.Settings, account, collector string) (Result, error) {
	// 2. Validate collected: is there something to judge, from the right
	// account, and does it match transform's input contract, CapturedS3?
	if err := utils.ValidateCollected(ctx, db, account); err != nil {
		return Result{}, fmt.Errorf("validate collected: %w", err)
	}

	// 3. Transform: decide which buckets anyone can read or list.
	snap, obs, err := transform(ctx, db, collector)
	if err != nil {
		return Result{}, fmt.Errorf("transform: %w", err)
	}

	// 4. Validate transformed: does the answer match transform's output
	// contract, S3Snapshot?
	if err := utils.ValidateTransformed(ctx, db, obs); err != nil {
		return Result{}, fmt.Errorf("validate transformed: %w", err)
	}

	// 5. Apply: Stave's controls judge the bytes just validated. Save the
	// findings of s.Controls beside the raw rows.
	assessment, err := apply(ctx, obs, s.ControlPrefix, s.Controls, snap.ObjectACLs)
	if err != nil {
		return Result{}, fmt.Errorf("apply: %w", err)
	}
	findings, err := utils.SaveFindings(ctx, db, obs, assessment, s.Controls)
	if err != nil {
		return Result{}, fmt.Errorf("apply: %w", err)
	}

	// 6. Remediate: get the commands that fix each finding. It never runs a
	// command: an engineer reads them first.
	fixes, err := remediation.Remediate(ctx, db, findings)
	if err != nil {
		return Result{}, fmt.Errorf("remediate: %w", err)
	}
	if err := utils.SaveFixes(ctx, db, fixes); err != nil {
		return Result{}, fmt.Errorf("remediate: %w", err)
	}
	result := Result{Problems: len(findings)}
	if err := db.QueryRowContext(ctx, `SELECT count(DISTINCT bucket) FROM unchecked`).Scan(&result.Unchecked); err != nil {
		return Result{}, err
	}
	return result, nil
}

// Compare writes to w what changed between the databases at before and after,
// and returns the worst verdict of a bucket.
func Compare(ctx context.Context, w io.Writer, before, after string) (verdict string, err error) {
	return utils.PrintChanges(ctx, w, queries, before, after)
}

// transform reads the collected rows and decides, for each bucket, whether
// anyone can read its objects and whether anyone can list them. It returns the
// answer, also as contract JSON.
func transform(ctx context.Context, db *sql.DB, collector string) (*s3.Snapshot, []byte, error) {
	snap, err := s3.Transform(ctx, db, s3.Options{CollectedBy: collector})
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
// under controlPrefix. An assessment that could not decide each of controls on
// every bucket is an error, except where objectACLs explains it.
func apply(ctx context.Context, obs []byte, controlPrefix string, controls, objectACLs []string) (*stave.Assessment, error) {
	assessment, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), ControlIDPrefix: controlPrefix})
	if err != nil {
		return nil, err
	}
	if err := utils.CheckDecided(assessment, controls, objectACLs); err != nil {
		return nil, err
	}
	return assessment, nil
}
