package utils

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Collect runs the Steampipe queries into a new database at path, whose
// tables schema makes, and returns it with the collector's ARN. A failure
// leaves no file: a half-filled one could read as "0 paths".
func Collect(ctx context.Context, c Connection, sp Steampipe, path, schema string, queries fs.FS) (db *sql.DB, collector string, err error) {
	if err := CheckExtension(sp.Extension); err != nil {
		return nil, "", err
	}
	if err := loadSteampipe(sp.Extension); err != nil {
		return nil, "", err
	}
	if db, err = CreateDatabase(ctx, "steampipe", path, schema); err != nil {
		return nil, "", err
	}
	if err := configureSteampipe(ctx, db, c); err != nil {
		return nil, "", errors.Join(err, db.Close(), os.Remove(path))
	}
	if err := runQueries(ctx, db, queries); err != nil {
		return nil, "", errors.Join(err, db.Close(), os.Remove(path))
	}
	if err := db.QueryRowContext(ctx, `SELECT arn FROM aws_sts_caller_identity`).Scan(&collector); err != nil {
		return nil, "", errors.Join(fmt.Errorf("caller identity: %w", err), db.Close(), os.Remove(path))
	}
	return db, collector, nil
}

// runQueries fills each table from queries/<table>.sql.
func runQueries(ctx context.Context, db *sql.DB, queries fs.FS) error {
	for _, table := range []string{"iam_user", "iam_role", "iam_group", "iam_policy"} { // iam_policy reads the first two
		query, err := fs.ReadFile(queries, "queries/"+table+".sql")
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+"\n"+string(query)); err != nil {
			return fmt.Errorf("Steampipe query %s: %w", table, err)
		}
	}
	return nil
}

// CreateDatabase makes a new database at path with schema's tables.
func CreateDatabase(ctx context.Context, driver, path, schema string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open(driver, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // Steampipe's configuration belongs to one connection
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}
