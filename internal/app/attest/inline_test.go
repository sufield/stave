package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

const testDoc = `{
  "schema_version": "obs.v0.1",
  "captured_at": "2026-01-01T00:00:00Z",
  "source": "collector",
  "generated_by": {"tool": "t"},
  "assets": [{"id": "bucket-a", "type": "storage_bucket", "properties": {"size": 12345678901234567890}}],
  "identities": [{"id": "role-a", "type": "iam_role"}]
}`

func sign(t *testing.T) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignDocument([]byte(testDoc), priv, InlineAttestation{SignedAt: "2026-01-02T00:00:00Z"})
	if err != nil {
		t.Fatalf("SignDocument: %v", err)
	}
	return out, pub
}

// edit decodes the signed document, applies change, and re-encodes it.
func edit(t *testing.T, doc []byte, change func(map[string]any)) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	change(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignDocument_Roundtrip(t *testing.T) {
	doc, pub := sign(t)
	if err := VerifyDocument(doc, pub); err != nil {
		t.Fatalf("verify untouched document: %v", err)
	}
}

// Signing must keep every input field, and numbers exactly as written.
func TestSignDocument_KeepsAllFields(t *testing.T) {
	doc, _ := sign(t)
	for _, want := range []string{`"identities"`, `"generated_by"`, `"role-a"`, `12345678901234567890`} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("signed document lost %s:\n%s", want, doc)
		}
	}
}

// Reformatting (key order, spacing) is not tampering.
func TestVerifyDocument_IgnoresFormatting(t *testing.T) {
	doc, pub := sign(t)
	compact := edit(t, doc, func(map[string]any) {})
	if err := VerifyDocument(compact, pub); err != nil {
		t.Fatalf("re-encoded document should verify: %v", err)
	}
}

func TestVerifyDocument_DetectsTampering(t *testing.T) {
	doc, pub := sign(t)
	cases := map[string]func(map[string]any){
		"captured_at": func(m map[string]any) { m["captured_at"] = "2025-01-01T00:00:00Z" },
		"source":      func(m map[string]any) { m["source"] = "someone-else" },
		"identities":  func(m map[string]any) { delete(m, "identities") },
		"assets": func(m map[string]any) {
			m["assets"].([]any)[0].(map[string]any)["id"] = "bucket-b"
		},
		"added field": func(m map[string]any) { m["sanitized"] = true },
		"signed_at": func(m map[string]any) {
			m["attestation"].(map[string]any)["signed_at"] = "2030-01-01T00:00:00Z"
		},
	}
	for name, change := range cases {
		if err := VerifyDocument(edit(t, doc, change), pub); err == nil {
			t.Errorf("changing %s: verification passed, want failure", name)
		}
	}
}

func TestVerifyDocument_WrongKey(t *testing.T) {
	doc, _ := sign(t)
	other, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDocument(doc, other); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("other key: want fingerprint mismatch, got %v", err)
	}
	// Without a recorded fingerprint, the signature check itself must fail.
	noFP := edit(t, doc, func(m map[string]any) {
		delete(m["attestation"].(map[string]any), "public_key_fingerprint")
	})
	if err := VerifyDocument(noFP, other); err == nil {
		t.Fatal("other key with no fingerprint: verification passed")
	}
}

func TestVerifyDocument_BadInput(t *testing.T) {
	doc, pub := sign(t)
	if err := VerifyDocument(doc, nil); err == nil {
		t.Error("nil public key: want error")
	}
	if err := VerifyDocument([]byte(testDoc), pub); err == nil || !strings.Contains(err.Error(), "no attestation") {
		t.Errorf("unsigned document: want 'no attestation', got %v", err)
	}
	if err := VerifyDocument(append(append([]byte{}, doc...), []byte(`{}`)...), pub); err == nil {
		t.Error("trailing data: want error")
	}
}
