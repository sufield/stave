# evidence

`evidence` keeps a SQLite capture and the JSON derived from it in one file.

`Create` copies a finished capture to a new file. It then runs each artifact's `Derive` function on that copy, read-only, and records the JSON returned along with its SHA-256 hash and the producer's name in an `_evidence` table. The original capture is never written to. `Verify` derives each artifact again from the same file and compares the bytes.

The package only works with SQLite files, bytes and hashes. It has no idea what the tables or the JSON mean, and it imports nothing outside the Go standard library. It never names a SQLite driver. Instead it reopens files through the driver of the `*sql.DB` you pass it, so that driver must accept `file:` URI addresses (`mattn/go-sqlite3` and `modernc.org/sqlite` both do).

> **An evidence file holds the raw captured data.** Protect it the same way you protect the capture itself.

```go
err := evidence.Create(ctx, src, "evidence.db", evidence.Artifact{
    Name:     "iam.snapshot",
    Format:   "obs.v0.1",
    Producer: "transform/1+abc123def456",
    Derive:   func(ctx context.Context, db *sql.DB) ([]byte, error) { ... },
})
rec, payload, err := evidence.Get(ctx, db, "iam.snapshot")
err = evidence.Verify(ctx, db, sameArtifact)
```

| Function | Does | Errors |
| :--- | :--- | :--- |
| `Create(ctx, src, dst, artifacts...)` | Copies `src` with `VACUUM INTO` to `<dst>.partial`, runs each `Derive` in order on a `mode=ro` handle to the copy, checks the output with `json.Valid`, inserts every row in one transaction, then renames the file to `dst`. Any failure removes `<dst>.partial`. | `ErrExists` if `dst` or `<dst>.partial` already exists; a wrapped error that names the failing artifact |
| `Get(ctx, db, name)` | Returns the record and the exact payload bytes after checking the hash | `ErrNotFound` if there is no table or no such row; `ErrCorrupt` if the hash doesn't match |
| `Verify(ctx, db, artifacts...)` | Checks each hash, derives the artifact again from a read-only handle to the same file, and compares the bytes | `ErrStale`, naming the artifact and both the recorded and current producer |

```sql
CREATE TABLE _evidence (
    name        TEXT PRIMARY KEY NOT NULL,
    format      TEXT NOT NULL,
    producer    TEXT NOT NULL,
    created_at  TEXT NOT NULL,               -- RFC 3339, UTC
    sha256      TEXT NOT NULL,               -- hex, over payload
    payload     TEXT NOT NULL CHECK (json_valid(payload))
);
```

Design choices:

- **`Derive` is a function you pass in.** The package runs it on the copied tables, so the JSON it records is guaranteed to come from the tables in the same file. There is no function for storing bytes you derived elsewhere, because those bytes couldn't be tied to these tables.
- **`Derive` must be deterministic.** `Verify` relies on that. A byte difference after editing a table, changing an option or changing the code shows up as `ErrStale`, even if nobody raised the producer's version. The recorded producer only helps explain the difference.

## What `Verify` does not prove

`Verify` shows that the file is internally consistent: the payload matches its hash, and the current code derives the same bytes from the tables. It does **not** prove where the file came from. Anyone who can edit the file can change the tables, the payload and the hash together, and `Verify` will still pass. Proving origin needs a signature, which this package doesn't provide.

## Tests

```bash
go test -race ./...   # 22 tests, one per SPEC.md rule plus extras; the test file alone uses mattn/go-sqlite3 (cgo)
```

The package will later move to its own repository as `github.com/sufield/evidence`. Its import path is already that name, so callers won't need to change anything.
