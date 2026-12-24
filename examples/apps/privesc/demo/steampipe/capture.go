package steampipe

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"

	"github.com/sufield/stave/examples/apps/privesc/contract"
	"github.com/sufield/transform/iam"
)

// PluginVersion is the Steampipe AWS extension release the demo is tested with.
const PluginVersion = "v1.38.2"

// Config says where the extension is and how to reach the emulator. It
// names files and never holds keys, so it is safe to log; its JSON form is
// the CaptureConfig contract.
type Config struct {
	Endpoint        string `json:"endpoint"`         // checked before any call
	CredentialsFile string `json:"credentials_file"` // the emulator's keys, read at capture
	CABundle        string `json:"ca_bundle"`        // must also be AWS_CA_BUNDLE, which the SDK reads
	Extension       string `json:"extension"`        // path to steampipe_sqlite_aws.so
}

// CheckConfig validates the config before the first AWS call: the
// CaptureConfig contract, then the loopback rule, the CA bundle the SDK
// will use, and the files it names.
func CheckConfig(cfg Config) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := contract.Check("capture", "input", "CaptureConfig", raw); err != nil {
		return err
	}
	if err := CheckEndpoint(cfg.Endpoint); err != nil {
		return err
	}
	if os.Getenv("AWS_CA_BUNDLE") != cfg.CABundle {
		return fmt.Errorf("AWS_CA_BUNDLE is %q, want the config's ca_bundle %q", os.Getenv("AWS_CA_BUNDLE"), cfg.CABundle)
	}
	for _, f := range []string{cfg.CredentialsFile, cfg.CABundle, cfg.Extension} {
		if _, err := os.Stat(f); err != nil {
			return err
		}
	}
	return nil
}

// captures materializes each Steampipe table into the snapshot schema
// (iam.Tables). Never set ignore_error_codes: a refused call must
// fail the capture, not read as an empty column.
var captures = []string{
	`CREATE TABLE snap.iam_user AS SELECT arn, name, groups, inline_policies, attached_policy_arns, permissions_boundary_arn, account_id FROM aws_iam_user`,
	`CREATE TABLE snap.iam_role AS SELECT arn, name, assume_role_policy, inline_policies, attached_policy_arns, permissions_boundary_arn, account_id FROM aws_iam_role`,
	`CREATE TABLE snap.iam_group AS SELECT arn, name, inline_policies, attached_policy_arns FROM aws_iam_group`,
	`CREATE TABLE snap.iam_policy AS SELECT arn, name, policy FROM aws_iam_policy WHERE is_attached`,
}

// captureBoundaries adds permissions-boundary policies, which are not
// "attached" and so not in the is_attached listing, fetching each by ARN.
func captureBoundaries(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `
SELECT DISTINCT b FROM (SELECT permissions_boundary_arn b FROM snap.iam_user
                        UNION SELECT permissions_boundary_arn FROM snap.iam_role)
 WHERE coalesce(b, '') <> '' AND b NOT IN (SELECT arn FROM snap.iam_policy)`)
	if err != nil {
		return err
	}
	var arns []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return err
		}
		arns = append(arns, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range arns {
		res, err := db.ExecContext(ctx, `INSERT INTO snap.iam_policy SELECT arn, name, policy FROM aws_iam_policy WHERE arn = ?`, a)
		if err != nil {
			return fmt.Errorf("capture boundary %s: %w", a, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("capture boundary %s: got %d rows", a, n)
		}
	}
	return nil
}

var register sync.Map // extension path -> driver name

func driverFor(ext string) string {
	name := "sqlite3_steampipe_" + strconv.Itoa(len(ext)) + "_" + ext
	if _, loaded := register.LoadOrStore(ext, name); !loaded {
		sql.Register(name, &sqlite3.SQLiteDriver{Extensions: []string{ext}})
	}
	return name
}

// Capture writes the snapshot to dst. It writes dst.partial and renames it
// only when every table and the account check succeed; on any error no
// database is left behind.
//
// The written file must pass the CapturedIAM contract before the rename;
// a failure there is this stage's own bug (output side).
func Capture(ctx context.Context, cfg Config, dst string) (err error) {
	if err := CheckConfig(cfg); err != nil {
		return err
	}
	accessKey, secretKey, err := ReadKeys(cfg.CredentialsFile)
	if err != nil {
		return fmt.Errorf("emulator keys: %w", err)
	}
	partial := dst + ".partial"
	_ = os.Remove(partial)
	defer func() {
		if err != nil {
			_ = os.Remove(partial)
		}
	}()

	db, err := sql.Open(driverFor(cfg.Extension), ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // the extension's configuration belongs to one connection

	hcl := fmt.Sprintf("regions = [\"us-east-1\"]\ndefault_region = \"us-east-1\"\nendpoint_url = %s\naccess_key = %s\nsecret_key = %s\nmax_error_retry_attempts = 1\n",
		strconv.Quote(cfg.Endpoint), strconv.Quote(accessKey), strconv.Quote(secretKey))
	if _, err := db.ExecContext(ctx, `SELECT steampipe_configure_aws(?)`, hcl); err != nil {
		return fmt.Errorf("configure steampipe: %w", err)
	}
	if _, err := db.ExecContext(ctx, `ATTACH DATABASE ? AS snap`, partial); err != nil {
		return err
	}
	for _, q := range captures {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("capture: %w", err)
		}
	}
	if err := captureBoundaries(ctx, db); err != nil {
		return err
	}
	if err := captureVersions(ctx, db, cfg, accessKey, secretKey); err != nil {
		return err
	}
	var account string
	err = db.QueryRowContext(ctx, `SELECT account_id FROM snap.iam_role UNION SELECT account_id FROM snap.iam_user LIMIT 1`).Scan(&account)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT account_id FROM snap.iam_role UNION SELECT account_id FROM snap.iam_user) WHERE account_id <> ?`, EmulatorAccount).Scan(&n); err != nil {
		return err
	}
	if n > 0 || (account != "" && account != EmulatorAccount) {
		return fmt.Errorf("captured account %q is not the emulator's %s: refusing", account, EmulatorAccount)
	}
	if _, err := db.ExecContext(ctx, iam.MetaDDL("snap")); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO snap._snapshot_meta VALUES (?, ?, ?, ?)`,
		time.Now().UTC().Format(time.RFC3339), EmulatorAccount, PluginVersion, iam.SchemaVersion); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `DETACH DATABASE snap`); err != nil {
		return err
	}
	if err := checkCaptured(ctx, partial); err != nil {
		return err
	}
	return os.Rename(partial, dst)
}

// checkCaptured validates the written file as a CapturedIAM document.
func checkCaptured(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	raw, err := iam.Captured(ctx, db)
	if err != nil {
		return err
	}
	return contract.Check("capture", "output", "CapturedIAM", raw)
}
