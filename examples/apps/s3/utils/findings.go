package utils

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"slices"

	"github.com/sufield/stave/pkg/stave"
)

// SaveFindings saves the contract JSON Stave was given (obs) and what Stave
// concluded: the findings of controls, which it also returns, and what it left
// undecided.
func SaveFindings(ctx context.Context, db *sql.DB, obs []byte, assessment *stave.Assessment, controls []string) (findings []stave.Finding, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	insert := func(query string, args ...any) {
		if err == nil { // the first error stops the rest
			_, err = tx.ExecContext(ctx, query, args...)
		}
	}
	insert(`INSERT INTO contract VALUES (?)`, string(obs))
	for _, f := range assessment.Findings {
		if !slices.Contains(controls, string(f.ControlID)) {
			continue // this app doesn't collect the data for it
		}
		findings = append(findings, f)
		insert(`INSERT INTO findings VALUES (?, ?, ?, ?)`, string(f.AssetID), string(f.ControlID), string(f.Severity), f.ControlName)
	}
	for _, f := range assessment.Indeterminate {
		insert(`INSERT INTO undecided VALUES (?, ?)`, string(f.AssetID), string(f.ControlID))
	}
	if err != nil {
		return nil, err
	}
	return findings, tx.Commit()
}

// The verdicts of make verify, as schema.sql's outcome view gives them.
const (
	Fixed     = "FIXED"
	NotFixed  = "NOT FIXED"
	Undecided = "UNDECIDED" // some of it can't be decided, and nothing is open
	NotFound  = "NOT FOUND" // the bucket isn't in the new snapshot
)

// PrintReport writes each problem, how to fix them, and the buckets that could
// not be fully checked, from the database at path to w.
func PrintReport(ctx context.Context, w io.Writer, path string) error {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}
	defer db.Close()
	return printLines(ctx, w, db, `SELECT line FROM screen WHERE page = 'before'`)
}

// PrintChanges saves what differs between the databases at before and after
// in the second one, with compare.sql, and writes it to w. verdict is that of
// the bucket the screen shows first: the worst one.
func PrintChanges(ctx context.Context, w io.Writer, queries fs.FS, before, after string) (verdict string, err error) {
	query, err := fs.ReadFile(queries, "compare.sql")
	if err != nil {
		return "", err
	}
	// mode=rw and mode=ro: a missing file is an error, not a new empty database.
	db, err := sql.Open("sqlite3", "file:"+after+"?mode=rw")
	if err != nil {
		return "", err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // an attached file belongs to one connection
	if _, err := db.ExecContext(ctx, `ATTACH ? AS was`, "file:"+before+"?mode=ro"); err != nil {
		return "", err
	}
	if _, err := db.ExecContext(ctx, string(query)); err != nil {
		return "", err
	}
	if err := db.QueryRowContext(ctx, `SELECT verdict FROM outcome WHERE n = 1`).Scan(&verdict); err != nil {
		return "", err
	}
	return verdict, printLines(ctx, w, db, `SELECT line FROM screen WHERE page = 'after'`)
}

// printLines writes the one column of query's rows to w.
func printLines(ctx context.Context, w io.Writer, db *sql.DB, query string) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		fmt.Fprintln(w, line)
	}
	return rows.Err()
}
