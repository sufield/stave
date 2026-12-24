package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var ctx = context.Background()

// open opens path through the test driver with the given SQLite mode.
func open(t *testing.T, path, mode string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=" + mode}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// source writes a small capture: item(id, v) and other(k), and returns it
// opened read-only with its path.
func source(t *testing.T, dir string) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(dir, "src.db")
	rw := open(t, path, "rwc")
	for _, q := range []string{
		`CREATE TABLE item (id INTEGER PRIMARY KEY, v TEXT)`,
		`INSERT INTO item VALUES (1, 'a'), (2, 'b'), (3, 'c')`,
		`CREATE TABLE other (k TEXT)`,
		`INSERT INTO other VALUES ('x'), ('y')`,
	} {
		if _, err := rw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rw.Close()
	return open(t, path, "ro"), path
}

// items derives the item rows as a JSON array.
func items(ctx context.Context, db *sql.DB) ([]byte, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, v FROM item ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]any
	for rows.Next() {
		var id int
		var v string
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		out = append(out, [2]any{id, v})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func artifact(name string) Artifact {
	return Artifact{Name: name, Format: "items.v1", Producer: "items/1", Derive: items}
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func dump(t *testing.T, db *sql.DB, table string) string {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM ` + table + ` ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var sb strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(vals)
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func mustNotExist(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists (err %v)", p, err)
		}
	}
}

func TestCreate_SourceUnchanged(t *testing.T) {
	dir := t.TempDir()
	src, path := source(t, dir)
	before := fileSHA(t, path)
	if err := Create(ctx, src, filepath.Join(dir, "ev.db"), artifact("a")); err != nil {
		t.Fatal(err)
	}
	if after := fileSHA(t, path); after != before {
		t.Errorf("source hash changed: %s -> %s", before, after)
	}
}

func TestCreate_CopiesTables(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	got := open(t, dst, "ro")
	for _, table := range []string{"item", "other"} {
		if a, b := dump(t, src, table), dump(t, got, table); a != b || a == "" {
			t.Errorf("table %s: source %q, copy %q", table, a, b)
		}
	}
}

func TestCreate_RecordsMetadata(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	start := time.Now().Add(-time.Second)
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	var name, format, producer, created, sum, payload string
	err := open(t, dst, "ro").QueryRow(`SELECT name, format, producer, created_at, sha256, payload FROM _evidence`).
		Scan(&name, &format, &producer, &created, &sum, &payload)
	if err != nil {
		t.Fatal(err)
	}
	if name != "a" || format != "items.v1" || producer != "items/1" {
		t.Errorf("got %q %q %q", name, format, producer)
	}
	at, err := time.Parse(time.RFC3339, created)
	if err != nil || !strings.HasSuffix(created, "Z") || at.Before(start.Truncate(time.Second)) || at.After(time.Now()) {
		t.Errorf("created_at %q (err %v) is not a current UTC RFC 3339 time", created, err)
	}
	h := sha256.Sum256([]byte(payload))
	if sum != hex.EncodeToString(h[:]) {
		t.Errorf("sha256 %s does not match the payload", sum)
	}
}

func TestCreate_TwoArtifacts(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	var order []string
	mk := func(name string) Artifact {
		a := artifact(name)
		a.Derive = func(ctx context.Context, db *sql.DB) ([]byte, error) {
			order = append(order, name)
			return items(ctx, db)
		}
		return a
	}
	if err := Create(ctx, src, dst, mk("second"), mk("first")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "second,first" {
		t.Errorf("derive order %v", order)
	}
	db := open(t, dst, "ro")
	for _, n := range []string{"first", "second"} {
		if _, _, err := Get(ctx, db, n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestCreate_DerivesFromCopy(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	var file string
	a := artifact("a")
	a.Derive = func(ctx context.Context, db *sql.DB) ([]byte, error) {
		var seq int
		var name string
		if err := db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&seq, &name, &file); err != nil {
			return nil, err
		}
		return items(ctx, db)
	}
	if err := Create(ctx, src, dst, a); err != nil {
		t.Fatal(err)
	}
	// SQLite reports the resolved path (/var is /private/var on macOS).
	want, _ := filepath.EvalSymlinks(dir)
	want = filepath.Join(want, "ev.db.partial")
	if got, _ := filepath.EvalSymlinks(filepath.Dir(file)); filepath.Join(got, filepath.Base(file)) != want {
		t.Errorf("derive read %q, want %q", file, want)
	}
}

func TestCreate_DeriveCannotWrite(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	a := artifact("a")
	a.Derive = func(ctx context.Context, db *sql.DB) ([]byte, error) {
		if _, err := db.ExecContext(ctx, `INSERT INTO item VALUES (9, 'z')`); err != nil {
			return nil, err
		}
		return []byte(`{}`), nil
	}
	err := Create(ctx, src, dst, a)
	if err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Fatalf("got %v, want a read-only error", err)
	}
	mustNotExist(t, dst, dst+".partial")
}

func TestCreate_RefusesExisting(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	for _, existing := range []string{"ev.db", "ev.db.partial"} {
		dst := filepath.Join(dir, "ev.db")
		p := filepath.Join(dir, existing)
		if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Create(ctx, src, dst, artifact("a")); !errors.Is(err, ErrExists) {
			t.Errorf("%s exists: got %v, want ErrExists", existing, err)
		}
		if b, _ := os.ReadFile(p); string(b) != "keep" {
			t.Errorf("%s was changed", existing)
		}
		os.Remove(p)
	}
}

func TestCreate_DeriveErrorLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	cause := errors.New("boom")
	a := artifact("broken")
	a.Derive = func(context.Context, *sql.DB) ([]byte, error) { return nil, cause }
	err := Create(ctx, src, dst, artifact("ok"), a)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "broken") {
		t.Errorf("got %v, want the cause wrapped with the artifact name", err)
	}
	mustNotExist(t, dst, dst+".partial")
}

func TestCreate_RejectsInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	a := artifact("bad")
	a.Derive = func(context.Context, *sql.DB) ([]byte, error) { return []byte(`{"a":`), nil }
	err := Create(ctx, src, dst, a)
	if err == nil || !strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "JSON") {
		t.Errorf("got %v, want an invalid-JSON error naming the artifact", err)
	}
	mustNotExist(t, dst, dst+".partial")
}

func TestCreate_RejectsBadArtifacts(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	noName, noFormat, noProducer, noDerive := artifact(""), artifact("a"), artifact("a"), artifact("a")
	noFormat.Format = ""
	noProducer.Producer = ""
	noDerive.Derive = nil
	for _, c := range []struct {
		name string
		arts []Artifact
		want string
	}{
		{"empty list", nil, "no artifacts"},
		{"empty name", []Artifact{noName}, "empty name"},
		{"empty format", []Artifact{noFormat}, "empty format"},
		{"empty producer", []Artifact{noProducer}, "empty producer"},
		{"nil derive", []Artifact{noDerive}, "nil Derive"},
		{"repeated name", []Artifact{artifact("a"), artifact("a")}, "repeated"},
	} {
		err := Create(ctx, src, dst, c.arts...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
		mustNotExist(t, dst, dst+".partial")
	}

	// A source that is already an evidence file is refused before the copy:
	// dst's folder is read-only, so a copy attempt would fail with SQLite's
	// error instead of ours.
	ev := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, ev, artifact("a")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	again := filepath.Join(locked, "again.db")
	err := Create(ctx, open(t, ev, "ro"), again, artifact("a"))
	if err == nil || !strings.Contains(err.Error(), "already an evidence file") {
		t.Errorf("source with _evidence: got %v, want our refusal", err)
	}
	mustNotExist(t, again, again+".partial")
}

func TestCreate_OddPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a b?c#d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Get(ctx, open(t, dst, "ro"), "a"); err != nil {
		t.Fatal(err)
	}
}

func TestCreate_Concurrent(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = Create(ctx, src, filepath.Join(dir, "ev"+string(rune('0'+i))+".db"), artifact("a"))
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("create %d: %v", i, err)
		}
	}
}

func TestGet_ReturnsPayload(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	want := []byte(`{"z": 1,  "a": [2]}`) // not canonical: must come back byte for byte
	a := artifact("a")
	a.Derive = func(context.Context, *sql.DB) ([]byte, error) { return want, nil }
	if err := Create(ctx, src, dst, a); err != nil {
		t.Fatal(err)
	}
	rec, got, err := Get(ctx, open(t, dst, "ro"), "a")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) || rec.Name != "a" || rec.Producer != "items/1" {
		t.Errorf("got %q %+v", got, rec)
	}
}

func TestGet_NotFound(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	if _, _, err := Get(ctx, src, "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no table: got %v, want ErrNotFound", err)
	}
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Get(ctx, open(t, dst, "ro"), "b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no row: got %v, want ErrNotFound", err)
	}
}

func TestGet_EditedPayload(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, dst, "rw").Exec(`UPDATE _evidence SET payload = '[]' WHERE name = 'a'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Get(ctx, open(t, dst, "ro"), "a"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("got %v, want ErrCorrupt", err)
	}
}

func TestVerify_Unchanged(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a"), artifact("b")); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, open(t, dst, "ro"), artifact("a"), artifact("b")); err != nil {
		t.Errorf("got %v, want nil", err)
	}
}

func TestVerify_Stale(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}

	// The producer's output changes.
	next := artifact("a")
	next.Producer = "items/2"
	next.Derive = func(context.Context, *sql.DB) ([]byte, error) { return []byte(`[]`), nil }
	err := Verify(ctx, open(t, dst, "ro"), next)
	if !errors.Is(err, ErrStale) || !strings.Contains(err.Error(), "items/1") || !strings.Contains(err.Error(), "items/2") {
		t.Errorf("changed producer: got %v, want ErrStale naming items/1 and items/2", err)
	}

	// A source row in dst is edited.
	if _, err := open(t, dst, "rw").Exec(`UPDATE item SET v = 'edited' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, open(t, dst, "ro"), artifact("a")); !errors.Is(err, ErrStale) {
		t.Errorf("edited row: got %v, want ErrStale", err)
	}
}

// R14: Get and Verify write nothing: same file hash, same folder listing.
func TestGetVerify_ReadOnly(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	listing := func() string {
		names, err := filepath.Glob(filepath.Join(dir, "*"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "\n")
	}
	beforeSum, beforeList := fileSHA(t, dst), listing()
	db := open(t, dst, "ro")
	if _, _, err := Get(ctx, db, "a"); err != nil {
		t.Fatalf("Get on mode=ro: %v", err)
	}
	if err := Verify(ctx, db, artifact("a")); err != nil {
		t.Fatalf("Verify on mode=ro: %v", err)
	}
	db.Close()
	if fileSHA(t, dst) != beforeSum {
		t.Error("the evidence file changed")
	}
	if l := listing(); l != beforeList {
		t.Errorf("folder changed:\n%s\nwant:\n%s", l, beforeList)
	}
}

// R15: nothing waits on a second connection when the caller's handles allow one.
func TestOneConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	src, _ := source(t, dir)
	src.SetMaxOpenConns(1)
	dst := filepath.Join(dir, "ev.db")
	a := artifact("a")
	a.Derive = func(ctx context.Context, db *sql.DB) ([]byte, error) {
		db.SetMaxOpenConns(1)
		return items(ctx, db)
	}
	if err := Create(ctx, src, dst, a); err != nil {
		t.Fatalf("Create: %v", err)
	}
	db := open(t, dst, "ro")
	db.SetMaxOpenConns(1)
	if _, _, err := Get(ctx, db, "a"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if err := Verify(ctx, db, a); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// R16: outside the standard library the package depends only on itself.
func TestImports_StandardLibraryOnly(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "github.com/sufield/evidence" {
		t.Errorf("non-standard dependencies:\n%s", got)
	}
}

// R17: no identifier or string literal in non-test code names a domain.
// Comments are exempt; imports are R16's job.
func TestNoDomainNames(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"iam", "aws", "steampipe", "stave", "obs.v"}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[*ast.BasicLit]bool{}
		for _, im := range file.Imports {
			imports[im.Path] = true
		}
		ast.Inspect(file, func(n ast.Node) bool {
			var text string
			switch n := n.(type) {
			case *ast.Ident:
				text = n.Name
			case *ast.BasicLit:
				if n.Kind != token.STRING || imports[n] {
					return true
				}
				text = n.Value
			default:
				return true
			}
			for _, w := range banned {
				if strings.Contains(strings.ToLower(text), w) {
					t.Errorf("%s: %q contains %q", fset.Position(n.Pos()), text, w)
				}
			}
			return true
		})
	}
}

// R18: the copy's schema is the source's plus _evidence, nothing else.
func TestCreate_OnlyEvidenceTable(t *testing.T) {
	dir := t.TempDir()
	src, _ := source(t, dir)
	dst := filepath.Join(dir, "ev.db")
	if err := Create(ctx, src, dst, artifact("a")); err != nil {
		t.Fatal(err)
	}
	schema := func(db *sql.DB, where string) string {
		rows, err := db.Query(`SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_master ` + where + ` ORDER BY type, name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var sb strings.Builder
		for rows.Next() {
			var a, b, c, d string
			if err := rows.Scan(&a, &b, &c, &d); err != nil {
				t.Fatal(err)
			}
			sb.WriteString(a + "|" + b + "|" + c + "|" + d + "\n")
		}
		return sb.String()
	}
	got := open(t, dst, "ro")
	if a, b := schema(src, ""), schema(got, `WHERE tbl_name != '_evidence'`); a != b {
		t.Errorf("schema outside _evidence changed:\nsource:\n%s\ncopy:\n%s", a, b)
	}
	if s := schema(got, `WHERE type = 'table' AND name = '_evidence'`); s == "" {
		t.Error("no _evidence table")
	}
}
