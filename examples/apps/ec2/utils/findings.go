package utils

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"

	"github.com/sufield/stave/pkg/stave"
)

// SaveFindings saves the contract JSON Stave was given (obs), the controls
// this app checks, and what Stave concluded: its findings, the chains with
// the controls that caused them, and what it left undecided.
func SaveFindings(ctx context.Context, db *sql.DB, obs []byte, assessment *stave.Assessment, controls []string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	insert := func(query string, args ...any) {
		if err == nil { // the first error stops the rest
			_, err = tx.ExecContext(ctx, query, args...)
		}
	}
	insert(`INSERT INTO contract VALUES (?)`, string(obs))
	for _, c := range controls {
		insert(`INSERT INTO checked VALUES (?)`, c)
	}
	for _, f := range assessment.Findings {
		insert(`INSERT INTO findings VALUES (?, ?, ?, ?)`, string(f.AssetID), string(f.ControlID), string(f.Severity), f.ControlName)
	}
	for _, c := range assessment.ChainFindings {
		insert(`INSERT INTO chains VALUES (?, ?, ?, ?)`, string(c.AssetID), string(c.ChainID), string(c.Severity), c.Description)
		for _, control := range c.ControlsFailing {
			insert(`INSERT INTO chain_controls VALUES (?, ?, ?)`, string(c.AssetID), string(c.ChainID), string(control))
		}
	}
	for _, f := range assessment.Indeterminate {
		insert(`INSERT INTO undecided VALUES (?, ?)`, string(f.AssetID), string(f.ControlID))
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// PrintReport writes the findings in the database at path, and how to fix
// them, to w.
func PrintReport(ctx context.Context, w io.Writer, path string) error {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}
	defer db.Close()
	for _, query := range []string{`SELECT line FROM report`, `SELECT line FROM how_to_fix`} {
		if err := printLines(ctx, w, db, query); err != nil {
			return err
		}
	}
	return nil
}

// PrintChanges writes what differs between the databases at before and
// after to w: queries/compare.sql, one query over both files.
func PrintChanges(ctx context.Context, w io.Writer, queries fs.FS, before, after string) error {
	query, err := fs.ReadFile(queries, "queries/compare.sql")
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // an attached file belongs to one connection
	// mode=ro: a missing file is an error, not a new empty database.
	if _, err := db.ExecContext(ctx, `ATTACH ? AS was; ATTACH ? AS now`, "file:"+before+"?mode=ro", "file:"+after+"?mode=ro"); err != nil {
		return err
	}
	return printLines(ctx, w, db, string(query))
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
