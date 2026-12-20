//go:build !windows

package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A symlinked directory anywhere in the output path must be refused,
// not only the final component: with --force and an existing target,
// d/link/report.json used to overwrite the file behind the link.
func TestSafeWriteFile_RefusesSymlinkedParentForExistingTarget(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(real, "report.json")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	opts := WriteOptions{Perm: 0o600, Overwrite: true, AllowSymlink: false}
	err := SafeWriteFile(filepath.Join(link, "report.json"), []byte("clobbered"), opts)
	if !errors.Is(err, ErrSymlinkForbidden) {
		t.Fatalf("SafeWriteFile through symlinked dir: err = %v, want ErrSymlinkForbidden", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "original" {
		t.Errorf("target was overwritten through the symlink: %q", got)
	}

	// --allow-symlink-output still permits it.
	opts.AllowSymlink = true
	if err := SafeWriteFile(filepath.Join(link, "report.json"), []byte("ok"), opts); err != nil {
		t.Errorf("AllowSymlink write: %v", err)
	}
}

// System symlinks owned by root (macOS /var -> /private/var, where
// t.TempDir lives) must not block ordinary writes.
func TestSafeWriteFile_AllowsRootOwnedSystemSymlinks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.json")
	if err := SafeWriteFile(p, []byte("x"), WriteOptions{Perm: 0o600, Overwrite: true}); err != nil {
		t.Fatalf("SafeWriteFile under TempDir: %v", err)
	}
	if err := SafeWriteFile(p, []byte("y"), WriteOptions{Perm: 0o600, Overwrite: true}); err != nil {
		t.Fatalf("overwrite under TempDir: %v", err)
	}
}
