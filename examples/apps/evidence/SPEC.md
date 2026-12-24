# Evidence Package Specification

## Status

Draft 2, 2026-12-24. Checked against `sufield/transform` at `d5846aa` and
`sufield/stave` at `0079a6672` (`~/work/transform`, `~/work/stave`, as
the app's `go.mod` points).

Requirement IDs R1 to R18 are permanent. Tests and later prompts cite
them; an ID is never renumbered or reused.

## 1. Purpose

`evidence` keeps a SQLite capture and the JSON derived from it in one
file, and proves later that they still match.

## 2. Owns and does not own

`evidence` owns the copy, the `_evidence` table and section 5.

- `capture` (`demo/steampipe`) writes the source file; `evidence` only reads it.
- `transform` (`github.com/sufield/transform/iam`) turns tables into `obs.v0.1`. `evidence` never imports it.
- `stave` (`github.com/sufield/stave/pkg/stave`) owns `obs.v0.1` and `out.v0.1`. `evidence` never imports it.
- The privesc app connects them: it builds each `Artifact` and passes its `Derive`.

## 3. API

```go
package evidence

var (
	ErrExists   = errors.New("evidence file already exists")
	ErrNotFound = errors.New("no such artifact")
	ErrCorrupt  = errors.New("artifact does not match its recorded hash")
	ErrStale    = errors.New("artifact differs from a fresh derivation")
)

type Artifact struct {
	Name     string // unique in the file, e.g. "iam.snapshot"
	Format   string // e.g. "obs.v0.1"
	Producer string // what made it, with its version
	Derive   func(ctx context.Context, db *sql.DB) ([]byte, error)
}

type Record struct {
	Name, Format, Producer, SHA256 string
	CreatedAt                      time.Time
}

func Create(ctx context.Context, src *sql.DB, dst string, artifacts ...Artifact) error
func Get(ctx context.Context, db *sql.DB, name string) (Record, []byte, error)
func Verify(ctx context.Context, db *sql.DB, artifacts ...Artifact) error
```

**`Create`**, in order:

1. Refuses a bad artifact list (R7).
2. Makes `dst` absolute. Returns `ErrExists` if `dst` or `<dst>.partial` exists (R3).
3. Copies `src` to `<dst>.partial` with `VACUUM INTO`, which works on a read-only source (R1, R2).
4. Opens the copy with `mode=ro`, runs each `Derive` in the order given, and refuses output that fails `json.Valid` (R5, R6).
5. Opens the copy with `mode=rw`, then creates `_evidence` and inserts every row in one transaction (R8, R18).
6. Renames the copy to `dst`. On any failure after step 2, removes `<dst>.partial` and returns an error that names the artifact and wraps the cause (R4).

The copy is reopened through `src.Driver()` at a `file:` URL built with
`net/url`, so odd paths work and no driver is named (R16).

**`Get`** returns the record and the exact payload after checking the
hash. It returns `ErrNotFound` if the table or row is missing, and
`ErrCorrupt` if the hash does not match (R9 to R11).

**`Verify`** calls `Get` for each artifact, derives it again from a
`mode=ro` handle to the same file and compares bytes; a mismatch is
`ErrStale` (R12 to R14).

## 4. Table

```sql
CREATE TABLE _evidence (
    name        TEXT PRIMARY KEY NOT NULL,
    format      TEXT NOT NULL,
    producer    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    payload     TEXT NOT NULL CHECK (json_valid(payload))
);
```

Every artifact kind is a row in this one table. A layout change needs a
new table name or a version, decided when it first happens.

## 5. Requirements

| ID | Rule | Test |
| :--- | :--- | :--- |
| R1 | `Create` never changes the source, and works when the source is opened with `mode=ro` | `TestCreate_SourceUnchanged` |
| R2 | `Create` copies every source table, row for row | `TestCreate_CopiesTables` |
| R3 | `Create` returns `ErrExists` if `dst` or `<dst>.partial` exists, and leaves both unchanged | `TestCreate_RefusesExisting` |
| R4 | If `Create` fails, it leaves no `dst` and no `.partial`, and the error names the artifact and wraps the cause | `TestCreate_DeriveErrorLeavesNothing` |
| R5 | Each `Derive` gets a read-only handle to the copy, and they run in the order given | `TestCreate_DerivesFromCopy`, also `TestCreate_TwoArtifacts`, `TestCreate_DeriveCannotWrite` |
| R6 | A payload that is not valid JSON is refused | `TestCreate_RejectsInvalidJSON` |
| R7 | `Create` refuses an empty list, an empty `Name`, `Format` or `Producer`, a nil `Derive`, a repeated name, or a source that already has `_evidence` | `TestCreate_RejectsBadArtifacts` |
| R8 | Each row records name, format, producer, UTC time (RFC 3339) and the hex SHA-256 of the exact payload bytes | `TestCreate_RecordsMetadata` |
| R9 | `Get` returns exactly the bytes `Derive` returned | `TestGet_ReturnsPayload` |
| R10 | `Get` returns `ErrNotFound` when the table or the row is missing | `TestGet_NotFound` |
| R11 | `Get` returns `ErrCorrupt` when the payload does not match its hash | `TestGet_EditedPayload` |
| R12 | `Verify` returns nil when nothing changed | `TestVerify_Unchanged` |
| R13 | `Verify` returns `ErrStale` when a fresh derivation differs, and the message names the artifact, the recorded producer and the current producer | `TestVerify_Stale` |
| R14 | `Get` and `Verify` never write, and work on a file opened with `mode=ro` | `TestGetVerify_ReadOnly` |
| R15 | Every function works with `SetMaxOpenConns(1)`: `evidence` holds no open rows while it calls `Derive` | `TestOneConnection` |
| R16 | Non-test code imports only the standard library, and no SQLite driver | `TestImports_StandardLibraryOnly` |
| R17 | `evidence` treats names, formats and payloads as opaque, and contains no IAM, AWS, Steampipe or Stave logic | `TestNoDomainNames` |
| R18 | `_evidence` is the only table `Create` adds, and it alters no other table | `TestCreate_OnlyEvidenceTable` |

## 6. What callers must provide

- **A deterministic `Derive`.** It must return the same bytes every time for the same tables. If it calls Stave, it sets `stave.Config.EvalTime` to the capture's `captured_at`, never the current time.
- **A driver that accepts `file:` URLs, `mode=ro` and `VACUUM INTO`.** `mattn/go-sqlite3` and `modernc.org/sqlite` both do.
- **A `Producer` that changes whenever the output can change.**

## 7. Integration

Names the privesc app uses, each confirmed in its checkout:

- `iam.Transform(ctx, db, iam.Options{}) (*iam.Snapshot, error)` and `(*iam.Snapshot).Reader() (io.Reader, error)`, from `~/work/transform/iam/iam.go`.
- `iam.Version`, from `iam/version.go`: `release+<12 hex digits of the paths.json hash>`.
- `iam.CheckSchema(ctx, db) (Meta, error)`, from `iam/schema.go`. It ignores unknown tables such as `_evidence`.
- `iam.CheckOutput(ctx, db, snapshot, paths) error`, from `iam/contract.go`.
- The app's `contract.Transform(ctx, db, iam.Options{}) (*iam.Snapshot, []byte, error)`, from `apps/privesc/contract/contract.go`: the `CapturedIAM` check, `iam.Transform`, `Reader`, the `IamSnapshot` check, then `iam.CheckOutput`.
- `stave.ApplyJSON(ctx, stave.Config) ([]byte, error)`, from `pkg/stave/apply.go`. It returns validated `out.v0.1` bytes. Input that breaks `obs.v0.1` fails with `stave.ErrSchemaValidation`.
- `stave.ObservationSchemaVersion`, from `pkg/stave/schema.go`.
- Exit codes: `transform.ExitInputError` (2) for an `ErrExists`, `ErrNotFound`, `ErrCorrupt` or `ErrStale`, and `transform.ExitInternal` (4) for anything else.

| Name | Format | Producer | Derive |
| :--- | :--- | :--- | :--- |
| `iam.snapshot` | `stave.ObservationSchemaVersion` | `"transform/" + iam.Version` | `contract.Transform` |
| `iam.findings.stave` | `out.v0.1` | Stave's, below | `stave.ApplyJSON` on the `iam.snapshot` bytes with `ControlIDPrefix: "CTL.IAM.ESCALATE."` |
| `iam.findings.app` | `out.v0.1` | Stave's, below | `stave.ApplyJSON` on the same bytes with `ControlsDir` set to the app's own controls |

Both findings artifacts set `EvalTime` to `captured_at` and keep Stave's
`out.v0.1` bytes unchanged; they are never merged. Their producer is
what Stave writes in its own output:
`stave <run.tool_version> policy:<first 12 hex digits of run.policy_fingerprint>`.
The app reads it by running `ApplyJSON` once on the capture before
`Create`. Go build info cannot be used: with a `replace` line it reads
`(devel)`.

## 8. Limits

- `Verify` does not prove where a file came from. Anyone who can edit the file can change the tables, payload and hash together.
- An evidence file holds the raw captured data. Protect it like the capture itself.
- A new transform or Stave version makes old evidence `ErrStale`. That means "made by different code", not "tampered with".

## 9. Iterations

Each iteration is test-first: new tests fail against stubs, then pass.

| # | Builds | Requirements | Gate |
| :--- | :--- | :--- | :--- |
| 1 | `Create` and `Get`, normal case (complete) | R1, R2, R5, R8, R9, R16, R17, R18 | 8 tests pass; the folder passes its tests when copied outside stave-labs |
| 2 | Failures (complete) | R3, R4, R6, R7, R10, R11 | 14 tests pass |
| 3 | `Verify` (complete) | R12, R13, R14, R15 | 18 tests pass |
| 4 | App commands `record` and `verify`, with the three artifacts | none new | The app's existing tests still pass; the findings match a direct run; the capture's hash is unchanged |

Iterations 1 to 3 are complete: 22 tests pass. Iteration 4 is partly
done: `record` and `verify` handle `iam.snapshot` only.
