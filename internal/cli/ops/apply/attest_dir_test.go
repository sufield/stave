package apply

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	appatt "github.com/sufield/stave/internal/app/attest"
	"github.com/sufield/stave/internal/core/evaluation"
)

const dirTestObs = `{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"test","assets":[{"id":"arn:aws:s3:::b","type":"aws_s3_bucket","properties":{}}]}`

// withAttestation rewrites the attestation field of a signed snapshot.
func withAttestation(t *testing.T, signed []byte, att any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(signed, &m); err != nil {
		t.Fatal(err)
	}
	if att == nil {
		delete(m, "attestation")
	} else {
		m["attestation"] = att
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func writeDir(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// When a verify key is given, every evaluated file must carry a valid
// signature. One signed file must not vouch for unsigned or stripped ones.
func TestVerifyObservationsDir_EveryFileMustBeSigned(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	good := signedObs(t, priv)

	var att map[string]any
	var m map[string]any
	_ = json.Unmarshal(good, &m)
	att, _ = m["attestation"].(map[string]any)
	emptySig := map[string]any{}
	for k, v := range att {
		emptySig[k] = v
	}
	emptySig["signature"] = ""

	failing := map[string][]byte{
		"unsigned file added":       []byte(dirTestObs),
		"signature stripped":        withAttestation(t, good, nil),
		"empty signature":           withAttestation(t, good, emptySig),
		"attestation not an object": withAttestation(t, good, "forged"),
	}
	for name, second := range failing {
		t.Run(name, func(t *testing.T) {
			dir := writeDir(t, map[string][]byte{"1.json": good, "2.json": second})
			status, err := verifyObservationsDir(dir, pub)
			if err == nil {
				t.Fatalf("status = %v with nil error, want FAILED", status.Status)
			}
			if status == nil || status.Status != evaluation.AttestationFailed {
				t.Errorf("status = %+v, want %s", status, evaluation.AttestationFailed)
			}
		})
	}
}

func TestVerifyObservationsDir_AllSignedIsVerified(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := writeDir(t, map[string][]byte{"1.json": signedObs(t, priv), "2.json": signedObs(t, priv)})
	status, err := verifyObservationsDir(dir, pub)
	if err != nil {
		t.Fatalf("verifyObservationsDir: %v", err)
	}
	if status.Status != evaluation.AttestationVerified {
		t.Errorf("status = %s, want %s", status.Status, evaluation.AttestationVerified)
	}
}

// A directory with no signatures at all stays UNSIGNED (so
// --require-signed can reject it with its own message).
func TestVerifyObservationsDir_NoneSignedIsUnsigned(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := writeDir(t, map[string][]byte{"1.json": []byte(dirTestObs), "2.json": []byte(dirTestObs)})
	status, err := verifyObservationsDir(dir, pub)
	if err != nil {
		t.Fatalf("verifyObservationsDir: %v", err)
	}
	if status.Status != evaluation.AttestationUnsigned {
		t.Errorf("status = %s, want %s", status.Status, evaluation.AttestationUnsigned)
	}
}

func signedObs(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	out, err := appatt.SignDocument([]byte(dirTestObs), priv, appatt.InlineAttestation{
		SignedAt:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		CollectorHostname: "test",
		CollectorVersion:  "stave-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
