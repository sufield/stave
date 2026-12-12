package cache

import (
	"os"
	"path/filepath"
	"testing"
)

// A changed, added or removed Soufflé output file must change the cache
// key; otherwise a new graph finding is served from a stale report.
func TestComputeGraphFindingsDigest(t *testing.T) {
	if d, err := ComputeGraphFindingsDigest(""); err != nil || d != "" {
		t.Fatalf("unused flag: got %q, %v; want empty", d, err)
	}
	dir := t.TempDir()
	digest := func() string {
		t.Helper()
		d, err := ComputeGraphFindingsDigest(dir)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty := digest()
	write("assume_cycle.csv", "a\tb\tc\n")
	added := digest()
	if added == empty {
		t.Fatal("adding a relation file did not change the digest")
	}
	write("assume_cycle.csv", "a\tb\td\n")
	if digest() == added {
		t.Fatal("changing a relation file did not change the digest")
	}
	write("notes.txt", "ignored")
	before := digest()
	write("notes.txt", "still ignored")
	if digest() != before {
		t.Fatal("a non-.csv file changed the digest")
	}
	if err := os.Remove(filepath.Join(dir, "assume_cycle.csv")); err != nil {
		t.Fatal(err)
	}
	if digest() != empty {
		t.Fatal("removing the relation file did not restore the empty digest")
	}
}
