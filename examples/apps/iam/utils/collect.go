package utils

import (
	"context"
	"database/sql"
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
	for _, table := range []string{"iam_user", "iam_role", "iam_group", "iam_policy"} { // iam_policy reads the first two
		query, err := fs.ReadFile(queries, table+".sql")
		if err != nil {
			return "", err
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+"\n"+string(query)); err != nil {
			return "", fmt.Errorf("Steampipe query %s: %w", table, err)
		}
	}
	if err := addPolicyVersions(ctx, db, c); err != nil {
		return "", fmt.Errorf("policy versions: %w", err)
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
