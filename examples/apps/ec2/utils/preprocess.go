package utils

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Preprocess makes the collected rows ready for transform. pluginVersion is
// the Steampipe release recorded with the snapshot.
func Preprocess(ctx context.Context, db *sql.DB, c Connection, pluginVersion string) error {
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

// checkRows refuses a snapshot with no instance to check, or not from account.
func checkRows(ctx context.Context, db *sql.DB, account string) error {
	if account == "" {
		return errors.New("no account to check the snapshot against")
	}
	var instances, gone, foreign int
	err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE state IN ('terminated', 'shutting-down')),
		count(*) FILTER (WHERE account_id IS NOT ?) FROM ec2_instance`, account).Scan(&instances, &gone, &foreign)
	switch {
	case err != nil:
		return err
	case instances == gone:
		return fmt.Errorf("%d instances collected, %d of them terminated: nothing was checked, so this says nothing about the account", instances, gone)
	case foreign > 0:
		return fmt.Errorf("refusing: %d instances are not in account %s", foreign, account)
	}
	return nil
}
