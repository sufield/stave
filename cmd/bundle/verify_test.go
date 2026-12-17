package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/crypto"
)

// writeBundle writes a .stave-bundle whose manifest matches its one data
// file. sig is the signature.json content; nil leaves the bundle unsigned.
func writeBundle(t *testing.T, sign func(manifest []byte) []byte) string {
	t.Helper()
	data := []byte(`{"findings":[]}`)
	sum := sha256.Sum256(data)
	manifest, err := json.Marshal(map[string]any{
		"schema_version": "bundle.v1",
		"files":          []map[string]any{{"file": "findings.json", "sha256": hex.EncodeToString(sum[:]), "size": len(data)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"manifest.json": manifest, "findings.json": data}
	if sign != nil {
		files["signature.json"] = sign(manifest)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "evidence.stave-bundle")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A bundle that only contains a file named signature.json must not pass
// --require-signature: nothing checked the signature without a key.
func TestVerify_RequireSignatureNeedsPublicKey(t *testing.T) {
	forged := writeBundle(t, func([]byte) []byte { return []byte(`{"signature":"not-a-signature"}`) })
	var out bytes.Buffer
	err := runVerify(&out, forged, "", true)
	var userErr *ui.UserError
	if !errors.As(err, &userErr) {
		t.Fatalf("--require-signature without --public-key: want a user error (exit 2), got %v; output %q", err, out.String())
	}
}

func TestVerify_RequireSignatureWithKey(t *testing.T) {
	privPEM, pubPEM, err := crypto.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "audit.pub")
	if err := os.WriteFile(keyPath, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	signed := writeBundle(t, func(manifest []byte) []byte {
		sig, err := signer.Sign(manifest)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"algorithm": "ed25519", "signature": string(sig)})
		return b
	})
	if err := runVerify(&bytes.Buffer{}, signed, keyPath, true); err != nil {
		t.Fatalf("genuinely signed bundle: %v", err)
	}

	forged := writeBundle(t, func([]byte) []byte {
		b, _ := json.Marshal(map[string]string{"algorithm": "ed25519", "signature": "AAAA"})
		return b
	})
	if err := runVerify(&bytes.Buffer{}, forged, keyPath, true); !errors.Is(err, ui.ErrViolationsFound) {
		t.Fatalf("forged signature with a key: want verification failure (exit 3), got %v", err)
	}
}
