// Package evidence keeps a capture and what was derived from it in one file.
//
// Create copies a finished SQLite capture to a new file, runs each
// artifact's Derive on the copy (read-only), and records the JSON it
// returns, with its hash and producer, in the copy's _evidence table. The
// capture itself is never written to. Verify derives again and compares
// bytes. The package knows SQLite files and bytes, nothing about what the
// tables or the JSON mean, and it never names a SQLite driver: it reopens
// files through the driver of the *sql.DB it is given, which must accept
// file: URI addresses.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

var (
	ErrExists   = errors.New("evidence file already exists")
	ErrNotFound = errors.New("no such artifact")
	ErrCorrupt  = errors.New("artifact does not match its recorded hash")
	ErrStale    = errors.New("artifact differs from a fresh derivation")
)

// Artifact is one JSON document derived from the captured tables.
type Artifact struct {
	Name     string // unique in the file, e.g. "iam.snapshot"
	Format   string // e.g. "obs.v0.1"
	Producer string // what made it, with its version

	// Derive must be deterministic. It gets a read-only database.
	Derive func(ctx context.Context, db *sql.DB) ([]byte, error)
}

// Record describes a stored artifact.
type Record struct {
	Name, Format, Producer, SHA256 string
	CreatedAt                      time.Time
}

const ddl = `CREATE TABLE _evidence (
    name        TEXT PRIMARY KEY NOT NULL,
    format      TEXT NOT NULL,
    producer    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    payload     TEXT NOT NULL CHECK (json_valid(payload))
)`

// Create copies src to dst, derives each artifact from the copy, in order,
// and records it there. src may be read-only and is never modified.
// Nothing is left at dst or <dst>.partial unless every step succeeds.
func Create(ctx context.Context, src *sql.DB, dst string, artifacts ...Artifact) error {
	if err := check(artifacts); err != nil {
		return err
	}
	if has, err := hasEvidence(ctx, src); err != nil {
		return err
	} else if has {
		return errors.New("evidence: the source is already an evidence file (it has an _evidence table)")
	}
	dst, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	partial := dst + ".partial"
	for _, p := range []string{dst, partial} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%w: %s", ErrExists, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if _, err := src.ExecContext(ctx, `VACUUM INTO ?`, partial); err != nil {
		os.Remove(partial)
		return fmt.Errorf("copy capture: %w", err)
	}
	if err := fill(ctx, src.Driver(), partial, artifacts); err != nil {
		os.Remove(partial)
		os.Remove(partial + "-journal")
		return err
	}
	// Rename replaces silently, so a dst made since the check above is refused here.
	if _, err := os.Lstat(dst); err == nil {
		os.Remove(partial)
		return fmt.Errorf("%w: %s", ErrExists, dst)
	}
	if err := os.Rename(partial, dst); err != nil {
		os.Remove(partial)
		return err
	}
	return nil
}

func check(artifacts []Artifact) error {
	if len(artifacts) == 0 {
		return errors.New("evidence: no artifacts")
	}
	seen := map[string]bool{}
	for i, a := range artifacts {
		switch {
		case a.Name == "":
			return fmt.Errorf("evidence: artifact %d has an empty name", i)
		case a.Format == "":
			return fmt.Errorf("evidence: artifact %q has an empty format", a.Name)
		case a.Producer == "":
			return fmt.Errorf("evidence: artifact %q has an empty producer", a.Name)
		case a.Derive == nil:
			return fmt.Errorf("evidence: artifact %q has a nil Derive", a.Name)
		case seen[a.Name]:
			return fmt.Errorf("evidence: artifact name %q is repeated", a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}

// fill derives every artifact from the copy read-only, then records them
// all in one transaction.
func fill(ctx context.Context, drv driver.Driver, path string, artifacts []Artifact) error {
	payloads := make([][]byte, len(artifacts))
	ro := openFile(drv, path, "ro")
	for i, a := range artifacts {
		b, err := derive(ctx, ro, a)
		if err != nil {
			ro.Close()
			return err
		}
		payloads[i] = b
	}
	if err := ro.Close(); err != nil {
		return err
	}

	rw := openFile(drv, path, "rw")
	defer rw.Close()
	tx, err := rw.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("create _evidence: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for i, a := range artifacts {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO _evidence (name, format, producer, created_at, sha256, payload) VALUES (?, ?, ?, ?, ?, ?)`,
			a.Name, a.Format, a.Producer, now, digest(payloads[i]), string(payloads[i])); err != nil {
			return fmt.Errorf("record artifact %q: %w", a.Name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return rw.Close()
}

func derive(ctx context.Context, db *sql.DB, a Artifact) ([]byte, error) {
	b, err := a.Derive(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("derive artifact %q: %w", a.Name, err)
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("derive artifact %q: output is not valid JSON", a.Name)
	}
	return b, nil
}

// Get returns a stored artifact after checking its hash.
func Get(ctx context.Context, db *sql.DB, name string) (Record, []byte, error) {
	has, err := hasEvidence(ctx, db)
	if err != nil {
		return Record{}, nil, err
	}
	if !has {
		return Record{}, nil, fmt.Errorf("%w: %q (no _evidence table)", ErrNotFound, name)
	}
	var r Record
	var created, payload string
	err = db.QueryRowContext(ctx,
		`SELECT name, format, producer, created_at, sha256, payload FROM _evidence WHERE name = ?`, name).
		Scan(&r.Name, &r.Format, &r.Producer, &created, &r.SHA256, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if err != nil {
		return Record{}, nil, err
	}
	b := []byte(payload)
	if digest(b) != r.SHA256 {
		return Record{}, nil, fmt.Errorf("%w: %q", ErrCorrupt, name)
	}
	if r.CreatedAt, err = time.Parse(time.RFC3339, created); err != nil {
		return Record{}, nil, fmt.Errorf("%w: %q created_at %q", ErrCorrupt, name, created)
	}
	return r, b, nil
}

// Verify checks each artifact's hash, derives it again from a read-only
// handle to the same file, and compares the bytes.
func Verify(ctx context.Context, db *sql.DB, artifacts ...Artifact) error {
	if err := check(artifacts); err != nil {
		return err
	}
	var seq int
	var schema, path string
	if err := db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&seq, &schema, &path); err != nil {
		return err
	}
	if path == "" {
		return errors.New("evidence: Verify needs a database file, not an in-memory database")
	}
	ro := openFile(db.Driver(), path, "ro")
	defer ro.Close()
	for _, a := range artifacts {
		rec, stored, err := Get(ctx, db, a.Name)
		if err != nil {
			return err
		}
		fresh, err := derive(ctx, ro, a)
		if err != nil {
			return err
		}
		if !bytes.Equal(stored, fresh) {
			return fmt.Errorf("%w: %q was recorded by %s; derived now by %s", ErrStale, a.Name, rec.Producer, a.Producer)
		}
	}
	return nil
}

// hasEvidence reports whether db already has an _evidence table.
func hasEvidence(ctx context.Context, db *sql.DB) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '_evidence'`).Scan(&n)
	return n > 0, err
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// openFile opens path with the given SQLite mode through drv, so the
// package never imports or names a driver. The URL form keeps paths with
// spaces, '?' or '#' intact.
func openFile(drv driver.Driver, path, mode string) *sql.DB {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=" + mode}
	return sql.OpenDB(connector{drv, u.String()})
}

type connector struct {
	drv  driver.Driver
	addr string
}

func (c connector) Connect(context.Context) (driver.Conn, error) { return c.drv.Open(c.addr) }
func (c connector) Driver() driver.Driver                        { return c.drv }
