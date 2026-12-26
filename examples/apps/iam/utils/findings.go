package utils

import (
	"context"
	"database/sql"
	"fmt"
	"io"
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
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings VALUES (?, ?, ?, ?)`,
			string(f.AssetID), string(f.ControlID), string(f.Severity), f.Remediation.Action); err != nil {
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

// PrintReport writes the findings in the database at path, and how to fix
// them, to w.
func PrintReport(ctx context.Context, w io.Writer, path string) error {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}
	defer db.Close()
	for _, query := range []string{`SELECT line FROM report`, `SELECT line FROM how_to_fix`} {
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
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}
