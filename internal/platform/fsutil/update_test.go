package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.yaml")
	opts := ConfigWriteOpts()
	add := func(s string) func([]byte) ([]byte, error) {
		return func(old []byte) ([]byte, error) { return append(old, s...), nil }
	}
	check := func(want string) {
		t.Helper()
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("content = %q, %v, want %q", got, err, want)
		}
		if _, err := os.Stat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the lock is still there: %v", err)
		}
	}

	if err := UpdateFile(path, opts, add("a")); err != nil { // creates the file
		t.Fatal(err)
	}
	check("a")

	// A private file stays private, and a failed change leaves the file alone.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateFile(path, opts, add("b")); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v, want 0600", info.Mode(), err)
	}
	refused := errors.New("refused")
	if err := UpdateFile(path, opts, func([]byte) ([]byte, error) { return nil, refused }); !errors.Is(err, refused) {
		t.Errorf("err = %v, want refused", err)
	}
	check("ab")

	// A link is refused, or with AllowSymlink kept, and its target changes.
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(path, link); err != nil {
		t.Skip(err)
	}
	if err := UpdateFile(link, opts, add("c")); !errors.Is(err, ErrSymlinkForbidden) {
		t.Errorf("err = %v, want ErrSymlinkForbidden", err)
	}
	opts.AllowSymlink = true
	if err := UpdateFile(link, opts, add("d")); err != nil {
		t.Fatal(err)
	}
	check("abd")
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v", err)
	}
}
