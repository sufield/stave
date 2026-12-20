//go:build !windows

package stave_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// `stave attest keygen` must honour the global --allow-symlink-output
// and --force flags; it hard-coded both off.
func TestSaveAttestKeyPairWith_HonoursWriteOptions(t *testing.T) {
	pub, priv, err := stave.GenerateAttestKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(link, "k")

	if _, _, err := stave.SaveAttestKeyPairWith(prefix, pub, priv, stave.AttestKeyWriteOptions{}); err == nil {
		t.Fatal("default options wrote through a symlinked directory")
	}
	if _, _, err := stave.SaveAttestKeyPairWith(prefix, pub, priv, stave.AttestKeyWriteOptions{AllowSymlink: true}); err != nil {
		t.Fatalf("AllowSymlink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(real, "k.pem")); err != nil {
		t.Fatalf("key not written behind the link: %v", err)
	}

	// Existing keys: refused without Overwrite, replaced with it.
	if _, _, err := stave.SaveAttestKeyPairWith(prefix, pub, priv, stave.AttestKeyWriteOptions{AllowSymlink: true}); err == nil {
		t.Fatal("overwrote existing keys without Overwrite")
	}
	if _, _, err := stave.SaveAttestKeyPairWith(prefix, pub, priv, stave.AttestKeyWriteOptions{AllowSymlink: true, Overwrite: true}); err != nil {
		t.Fatalf("Overwrite: %v", err)
	}
}
