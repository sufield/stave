package stave_test

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/pkg/stave"
)

func TestSignSnapshot_RejectsNonObservation(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	assessment := `{"schema_version":"out.v0.1","findings":[{"id":"F1"}]}`
	_, err = stave.SignSnapshot([]byte(assessment), priv, "", "test", time.Now())
	if err == nil {
		t.Fatal("expected error signing non-observation file")
	}
	if !strings.Contains(err.Error(), "no assets array") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSignSnapshot_AcceptsObservation(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	obs := `{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"test","assets":[{"id":"arn:aws:s3:::b","type":"aws_s3_bucket","properties":{}}]}`
	out, err := stave.SignSnapshot([]byte(obs), priv, "", "test", time.Now())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("expected non-empty output")
	}
}

// A signed snapshot must still load (the observation schema allows the
// attestation field), keep its identities, and fail verification when
// captured_at is changed: the signature covers the whole snapshot.
func TestSignSnapshot_SignedSnapshotLoadsAndCoversEveryField(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A real fixture with identities, so it passes the schema unsigned.
	obs, err := os.ReadFile("../../testdata/e2e/e2e-h1-shopify-94087/observations/2015-10-15T000000Z.json")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := stave.SignSnapshot(obs, priv, "", "test", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "2015-10-15T000000Z.json")
	if err := os.WriteFile(path, signed, 0o600); err != nil {
		t.Fatal(err)
	}
	snaps, err := observations.LoadFile(path)
	if err != nil {
		t.Fatalf("signed snapshot must load: %v", err)
	}
	if len(snaps) != 1 || len(snaps[0].Identities) != 1 {
		t.Fatalf("signing must keep identities, loaded %+v", snaps)
	}

	if ok, err := stave.VerifySnapshot(signed, pub); err != nil || !ok {
		t.Fatalf("untouched snapshot: verified=%v err=%v", ok, err)
	}
	tampered := strings.Replace(string(signed), "2015-10-15T00:00:00Z", "2015-10-01T00:00:00Z", 1)
	if tampered == string(signed) {
		t.Fatal("test setup: captured_at not found in signed output")
	}
	if ok, _ := stave.VerifySnapshot([]byte(tampered), pub); ok {
		t.Fatal("changing captured_at must fail verification")
	}
}
