package utils

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Preprocess makes the collected rows complete and ready for transform. It
// takes the Connection because addPolicyVersions calls AWS; pluginVersion
// is the Steampipe release recorded with the snapshot.
func Preprocess(ctx context.Context, db *sql.DB, c Connection, pluginVersion string) error {
	if err := addPolicyVersions(ctx, db, c); err != nil {
		return fmt.Errorf("policy versions: %w", err)
	}
	if err := recordSource(ctx, db, c.Account, pluginVersion); err != nil {
		return fmt.Errorf("snapshot source: %w", err)
	}
	return checkRows(ctx, db, c.Account)
}

// recordSource writes _snapshot_meta: when, from which account, with which
// Steampipe release. schema.sql sets schema_version.
func recordSource(ctx context.Context, db *sql.DB, account, pluginVersion string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version) VALUES (?, ?, ?)`,
		time.Now().UTC().Format(time.RFC3339), account, pluginVersion)
	return err
}

// checkRows refuses a snapshot that is empty or not from account.
func checkRows(ctx context.Context, db *sql.DB, account string) error {
	if account == "" {
		return errors.New("no account to check the snapshot against")
	}
	var principals, foreign int
	err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE account_id IS NOT ?)
		FROM (SELECT account_id FROM iam_user UNION ALL SELECT account_id FROM iam_role)`, account).Scan(&principals, &foreign)
	switch {
	case err != nil:
		return err
	case principals == 0:
		return errors.New("no users or roles were collected")
	case foreign > 0:
		return fmt.Errorf("refusing: %d users or roles are not in account %s", foreign, account)
	}
	return nil
}
