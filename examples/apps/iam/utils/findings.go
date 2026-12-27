package utils

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/iam"
)

// SaveFindings saves the contract JSON Stave was given (obs), its findings,
// and the policy statements behind them.
func SaveFindings(ctx context.Context, db *sql.DB, snap *iam.Snapshot, obs []byte, findings []stave.Finding) error {
	grants, err := snap.Grants()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO contract VALUES (?)`, string(obs)); err != nil {
		return err
	}
	for _, f := range findings {
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings VALUES (?, ?, ?, ?, ?)`,
			string(f.AssetID), string(f.ControlID), string(f.Severity), f.ControlName, f.Remediation.Action); err != nil {
			return err
		}
	}
	for _, g := range grants {
		if _, err := tx.ExecContext(ctx, `INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?)`,
			g.AssetID, g.Control, g.Action, g.Policy, g.Statement, g.Latent, strings.Join(g.UndecidedConditions, ", ")); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PrintReport writes each problem, and how to fix them, from the database at
// path to w.
func PrintReport(ctx context.Context, w io.Writer, path string) error {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}
	defer db.Close()
	return printLines(ctx, w, db, `SELECT line FROM screen WHERE page = 'before'`)
}

// PrintChanges saves what differs between the databases at before and after
// in the second one, with compare.sql, and writes it to w, with how to fix
// what is still open. fixed is what the screen says: true only if every problem in before is gone and none is new.
func PrintChanges(ctx context.Context, w io.Writer, queries fs.FS, before, after string) (fixed bool, err error) {
	query, err := fs.ReadFile(queries, "compare.sql")
	if err != nil {
		return false, err
	}
	// mode=rw and mode=ro: a missing file is an error, not a new empty database.
	db, err := sql.Open("sqlite3", "file:"+after+"?mode=rw")
	if err != nil {
		return false, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // an attached file belongs to one connection
	if _, err := db.ExecContext(ctx, `ATTACH ? AS was`, "file:"+before+"?mode=ro"); err != nil {
		return false, err
	}
	if _, err := db.ExecContext(ctx, string(query)); err != nil {
		return false, err
	}
	if err := db.QueryRowContext(ctx, `SELECT is_fixed FROM verdict`).Scan(&fixed); err != nil {
		return false, err
	}
	return fixed, printLines(ctx, w, db, `SELECT line FROM screen WHERE page = 'after'`)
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
