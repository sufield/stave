package utils

import (
	"context"
	"database/sql"
	"fmt"
	"os"

	"github.com/mattn/go-sqlite3"
)

// Steampipe is its AWS extension and the extension's release, which is
// recorded with each snapshot.
type Steampipe struct {
	Extension, Version string
}

// CheckExtension says whether the extension is at path.
func CheckExtension(path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("%w (make demo has it in its image)", err)
	}
	return nil
}

// steampipe is never closed: closing the last connection unloads the
// extension, and its Go runtime cannot start twice in one process.
var steampipe *sql.DB

// loadSteampipe loads Steampipe's AWS extension into SQLite, where
// SELECT ... FROM aws_s3_bucket then calls AWS.
func loadSteampipe(extension string) (err error) {
	if steampipe == nil {
		sql.Register("steampipe", &sqlite3.SQLiteDriver{Extensions: []string{extension}})
		if steampipe, err = sql.Open("steampipe", ":memory:"); err != nil {
			return err
		}
	}
	return steampipe.Ping()
}

// configureSteampipe points the extension on db's connection at c. It must
// run again before every collection: until it does, the extension may answer
// from its cache, with the data of the collection before.
func configureSteampipe(ctx context.Context, db *sql.DB, c Connection) error {
	// s3_force_path_style: the emulator is at an IP address.
	config := fmt.Sprintf("regions = [%q]\ndefault_region = %q\nendpoint_url = %q\naccess_key = %q\nsecret_key = %q\ns3_force_path_style = true\nmax_error_retry_attempts = %d\n",
		c.Region, c.Region, c.Endpoint, c.KeyID, c.Secret, c.Retries)
	if _, err := db.ExecContext(ctx, `SELECT steampipe_configure_aws(?)`, config); err != nil {
		return fmt.Errorf("configure Steampipe: %w", err)
	}
	return nil
}
