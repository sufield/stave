package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"

	"github.com/sufield/evidence"
	"github.com/sufield/stave/pkg/stave"

	"github.com/sufield/stave/examples/apps/privesc/contract"
	"github.com/sufield/transform/iam"
)

// snapshotArtifact is the obs.v0.1 snapshot as an evidence artifact. Derive
// runs produce, then the IamSnapshot check. Stave's own obs.v0.1 check is
// not public yet (pending.md), and every valid IamSnapshot is valid obs.v0.1.
func snapshotArtifact(produce func(context.Context, *sql.DB) ([]byte, error)) evidence.Artifact {
	return evidence.Artifact{
		Name:     "iam.snapshot",
		Format:   stave.ObservationSchemaVersion,
		Producer: "transform/" + iam.Version,
		Derive: func(ctx context.Context, db *sql.DB) ([]byte, error) {
			b, err := produce(ctx, db)
			if err != nil {
				return nil, err
			}
			if err := contract.Check("transform", "output", "IamSnapshot", b); err != nil {
				return nil, err
			}
			return b, nil
		},
	}
}

// transformSnapshot is the snapshot evaluate reads: the same options, so
// the recorded bytes are the bytes Stave evaluates.
func transformSnapshot(ctx context.Context, db *sql.DB) ([]byte, error) {
	_, obs, err := contract.Transform(ctx, db, iam.Options{})
	return obs, err
}

// openReadOnly opens a SQLite file read-only; the URL form keeps odd paths intact.
func openReadOnly(path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	return sql.Open("sqlite3", u.String())
}

// evidenceExit maps errors to exit codes: the evidence sentinels and broken
// input contracts are bad input (2), anything else is internal (4).
func evidenceExit(stderr io.Writer, what string, err error) int {
	for _, e := range []error{evidence.ErrExists, evidence.ErrNotFound, evidence.ErrCorrupt, evidence.ErrStale} {
		if errors.Is(err, e) {
			fmt.Fprintln(stderr, what+":", err)
			return 2
		}
	}
	return fail(stderr, what, err, 4)
}

func principals(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM iam_user) + (SELECT count(*) FROM iam_role)`).Scan(&n)
	return n, err
}

func record(ctx context.Context, src, dst string, stdout, stderr io.Writer) int {
	if _, err := os.Stat(src); err != nil {
		fmt.Fprintf(stderr, "no snapshot at %s; run \"privesc-demo capture\" first\n", src)
		return 2
	}
	db, err := openReadOnly(src)
	if err != nil {
		return evidenceExit(stderr, "record", err)
	}
	defer db.Close()
	if err := evidence.Create(ctx, db, dst, snapshotArtifact(transformSnapshot)); err != nil {
		return evidenceExit(stderr, "record", err)
	}
	return summary(ctx, dst, "", stdout, stderr, true)
}

func verify(ctx context.Context, path string, stdout, stderr io.Writer) int {
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(stderr, "no evidence at %s; run \"privesc-demo record\" first\n", path)
		return 2
	}
	db, err := openReadOnly(path)
	if err != nil {
		return evidenceExit(stderr, "verify", err)
	}
	defer db.Close()
	if err := evidence.Verify(ctx, db, snapshotArtifact(transformSnapshot)); err != nil {
		return evidenceExit(stderr, "verify", err)
	}
	return summary(ctx, path, "ok ", stdout, stderr, false)
}

// summary prints the recorded artifact's principals, size and hash.
func summary(ctx context.Context, path, prefix string, stdout, stderr io.Writer, size bool) int {
	db, err := openReadOnly(path)
	if err != nil {
		return evidenceExit(stderr, "read evidence", err)
	}
	defer db.Close()
	rec, payload, err := evidence.Get(ctx, db, "iam.snapshot")
	if err != nil {
		return evidenceExit(stderr, "read evidence", err)
	}
	n, err := principals(ctx, db)
	if err != nil {
		return evidenceExit(stderr, "read evidence", err)
	}
	if size {
		fmt.Fprintf(stdout, "%sprincipals=%d bytes=%d sha256=%s\n", prefix, n, len(payload), rec.SHA256)
	} else {
		fmt.Fprintf(stdout, "%sprincipals=%d sha256=%s\n", prefix, n, rec.SHA256)
	}
	return 0
}
