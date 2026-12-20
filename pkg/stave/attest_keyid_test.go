package stave_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// `attest sign --key-id` must label the key without breaking
// verification: the label used to overwrite public_key_fingerprint, so
// a snapshot signed with --key-id prod-2026 never verified.
func TestSignSnapshot_KeyIDStillVerifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := stave.SignSnapshot([]byte(dirTestObs), priv, "prod-2026", "test", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := stave.VerifySnapshot(signed, pub)
	if err != nil || !ok {
		t.Fatalf("VerifySnapshot = %v, %v; want true, nil", ok, err)
	}

	var doc struct {
		Attestation struct {
			KeyID       string `json:"key_id"`
			Fingerprint string `json:"public_key_fingerprint"`
		} `json:"attestation"`
	}
	if err := json.Unmarshal(signed, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Attestation.KeyID != "prod-2026" {
		t.Errorf("key_id = %q, want prod-2026", doc.Attestation.KeyID)
	}
	fp := sha256.Sum256(pub)
	if want := "sha256:" + hex.EncodeToString(fp[:]); doc.Attestation.Fingerprint != want {
		t.Errorf("public_key_fingerprint = %q, want %q", doc.Attestation.Fingerprint, want)
	}

	// A real observation signed with --key-id must still pass the
	// observation schema (attestation allows no unknown fields).
	real, err := os.ReadFile(filepath.Join("..", "..", "examples", "demo-s3-public-read", "fixtures", "observations", "2026-01-14T000000Z.json"))
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	signedReal, err := stave.SignSnapshot(real, priv, "prod-2026", "test", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stave.LoadSnapshotFile(writeTemp(t, signedReal)); err != nil {
		t.Errorf("signed snapshot with key_id does not load (schema): %v", err)
	}
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	return writeDir(t, map[string][]byte{"snap.json": data}) + "/snap.json"
}
