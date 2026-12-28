package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Collect takes a snapshot of the account into a new database at path, whose
// tables schema makes, and returns it with the collector's ARN.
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
	if collector, err = takeSnapshot(ctx, db, c, sp.Version, queries); err != nil {
		return nil, "", errors.Join(err, db.Close())
	}
	return db, collector, nil
}

// takeSnapshot fills each table from <table>.sql, adds what Steampipe can't
// read, and records when, from which account and with which Steampipe release.
func takeSnapshot(ctx context.Context, db *sql.DB, c Connection, version string, queries fs.FS) (collector string, err error) {
	if err := configureSteampipe(ctx, db, c); err != nil {
		return "", err
	}
	for _, table := range []string{"iam_user", "iam_role", "iam_group", "iam_policy"} {
		query, err := fs.ReadFile(queries, table+".sql")
		if err != nil {
			return "", err
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+"\n"+string(query)); err != nil {
			return "", fmt.Errorf("Steampipe query %s: %w", table, err)
		}
	}
	if err := addBoundaries(ctx, db); err != nil {
		return "", fmt.Errorf("permissions boundaries: %w", err)
	}
	if err := addAuthorizationDetails(ctx, db, c); err != nil {
		return "", fmt.Errorf("authorization details: %w", err)
	}
	// schema.sql sets schema_version.
	if _, err := db.ExecContext(ctx, `INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version) VALUES (?, ?, ?)`,
		time.Now().UTC().Format(time.RFC3339), c.Account, version); err != nil {
		return "", fmt.Errorf("snapshot source: %w", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT arn FROM aws_sts_caller_identity`).Scan(&collector); err != nil {
		return "", fmt.Errorf("caller identity: %w", err)
	}
	return collector, nil
}

// addBoundaries adds each permissions boundary that is not attached anywhere to
// iam_policy. It runs one query for each: Steampipe answers only the first
// lookup of a query, so a join of all boundaries lost the others.
func addBoundaries(ctx context.Context, db *sql.DB) error {
	var list string
	if err := db.QueryRowContext(ctx, `
		SELECT json_group_array(arn) FROM (
			SELECT permissions_boundary_arn AS arn FROM iam_user WHERE permissions_boundary_arn <> ''
			UNION SELECT permissions_boundary_arn FROM iam_role WHERE permissions_boundary_arn <> ''
			EXCEPT SELECT arn FROM iam_policy)`).Scan(&list); err != nil {
		return err
	}
	var arns []string
	if err := json.Unmarshal([]byte(list), &arns); err != nil {
		return err
	}
	for _, arn := range arns {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_policy SELECT arn, name, policy FROM aws_iam_policy WHERE arn = ?`, arn); err != nil {
			return err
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
