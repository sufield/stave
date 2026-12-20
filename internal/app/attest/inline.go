// Package attest provides snapshot tamper detection via Ed25519 signatures.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// SignatureAlgorithm names the cryptographic signature algorithm.
type SignatureAlgorithm string

const (
	AlgorithmEd25519 SignatureAlgorithm = "Ed25519"
)

// KeyFingerprint represents a SHA-256 public key fingerprint.
type KeyFingerprint string

// String returns the raw string representation of the fingerprint.
func (f KeyFingerprint) String() string {
	return string(f)
}

// IsEmpty reports whether the fingerprint string is empty or contains only whitespace.
func (f KeyFingerprint) IsEmpty() bool {
	return strings.TrimSpace(string(f)) == ""
}

// HasPrefix reports whether the fingerprint starts with the given prefix (e.g. "sha256:").
func (f KeyFingerprint) HasPrefix(prefix string) bool {
	return strings.HasPrefix(strings.ToLower(string(f)), strings.ToLower(prefix))
}

// Digest returns the hex digest portion after the algorithm prefix (e.g. "sha256:").
func (f KeyFingerprint) Digest() string {
	str := string(f)
	if _, after, ok := strings.Cut(str, ":"); ok {
		return after
	}
	return str
}

// MatchesPublicKey reports whether this fingerprint matches the given Ed25519 public key.
func (f KeyFingerprint) MatchesPublicKey(pubKey ed25519.PublicKey) bool {
	if f.IsEmpty() {
		return true
	}
	fp := sha256.Sum256(pubKey)
	expectedFp := "sha256:" + hex.EncodeToString(fp[:])
	return strings.EqualFold(string(f), expectedFp)
}

// Signature represents a base64-encoded cryptographic signature string.
type Signature string

// String returns the raw string representation of the signature.
func (s Signature) String() string {
	return string(s)
}

// IsEmpty reports whether the signature is empty or contains only whitespace.
func (s Signature) IsEmpty() bool {
	return strings.TrimSpace(string(s)) == ""
}

// Decode base64-decodes the signature into raw bytes.
func (s Signature) Decode() ([]byte, error) {
	if s.IsEmpty() {
		return nil, errors.New("empty signature")
	}
	bytes, err := base64.StdEncoding.DecodeString(string(s))
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	return bytes, nil
}

// InlineAttestation is the attestation field embedded in observation JSON.
type InlineAttestation struct {
	SignedAt             string             `json:"signed_at"`
	CollectorHostname    string             `json:"collector_hostname,omitempty"`
	CollectorVersion     string             `json:"collector_version,omitempty"`
	SignatureAlgorithm   SignatureAlgorithm `json:"signature_algorithm"`
	PublicKeyFingerprint KeyFingerprint     `json:"public_key_fingerprint"`
	// KeyID is an optional operator label for the signing key
	// (`attest sign --key-id`). It is signed but not used to match the
	// key; the fingerprint, always derived from the key, does that.
	KeyID     string    `json:"key_id,omitempty"`
	Signature Signature `json:"signature"`
}

// attestationField is the top-level key that holds the inline attestation.
const attestationField = "attestation"

// SignDocument signs an observation snapshot document and returns it with
// the attestation added under "attestation". The signature covers the
// whole document: every top-level field (captured_at, source, assets,
// identities, and any other) plus the attestation's own metadata. Only
// the signature value itself is left out. Every field of the input is
// kept in the output, and numbers keep their exact text.
//
// The returned document is indented JSON with keys in sorted order.
// meta supplies everything but the signature; its signature is ignored.
func SignDocument(doc []byte, privateKey ed25519.PrivateKey, meta InlineAttestation) ([]byte, error) {
	fields, err := decodeDocument(doc)
	if err != nil {
		return nil, err
	}
	pubKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("private key does not produce Ed25519 public key")
	}
	meta.SignatureAlgorithm = AlgorithmEd25519
	if meta.PublicKeyFingerprint.IsEmpty() {
		fp := sha256.Sum256(pubKey)
		meta.PublicKeyFingerprint = KeyFingerprint("sha256:" + hex.EncodeToString(fp[:]))
	}
	meta.Signature = ""

	payload, err := signedPayload(fields, meta)
	if err != nil {
		return nil, err
	}
	meta.Signature = Signature(base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	fields[attestationField] = meta

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(fields); err != nil {
		return nil, fmt.Errorf("encode attested snapshot: %w", err)
	}
	return buf.Bytes(), nil
}

// VerifyDocument checks the inline attestation of a document produced by
// SignDocument. Any change to any field, including captured_at, source,
// identities or the attestation's metadata, makes it fail.
func VerifyDocument(doc []byte, publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key: expected %d bytes, got %d", ed25519.PublicKeySize, len(publicKey))
	}
	fields, err := decodeDocument(doc)
	if err != nil {
		return err
	}
	raw, ok := fields[attestationField]
	if !ok || raw == nil {
		return errors.New("no attestation present")
	}
	attBytes, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("read attestation: %w", err)
	}
	var att InlineAttestation
	if uerr := json.Unmarshal(attBytes, &att); uerr != nil {
		return fmt.Errorf("read attestation: %w", uerr)
	}
	if !att.PublicKeyFingerprint.IsEmpty() && !att.PublicKeyFingerprint.MatchesPublicKey(publicKey) {
		fp := sha256.Sum256(publicKey)
		return fmt.Errorf("public key fingerprint mismatch: expected sha256:%s, got %s", hex.EncodeToString(fp[:]), att.PublicKeyFingerprint)
	}
	sigBytes, err := att.Signature.Decode()
	if err != nil {
		return err
	}
	att.Signature = ""
	payload, err := signedPayload(fields, att)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, payload, sigBytes) {
		return errors.New("attestation signature verification failed — the snapshot may have been tampered with")
	}
	return nil
}

// decodeDocument reads one JSON object, keeping numbers as their text.
func decodeDocument(doc []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var fields map[string]any
	if err := dec.Decode(&fields); err != nil {
		return nil, fmt.Errorf("parse snapshot: %w", err)
	}
	if fields == nil {
		return nil, errors.New("parse snapshot: not a JSON object")
	}
	if dec.More() {
		return nil, errors.New("parse snapshot: extra data after the JSON object")
	}
	return fields, nil
}

// signedPayload is the canonical bytes the signature covers: the document
// with the attestation replaced by meta minus its signature. json.Marshal
// writes map keys in sorted order, so the bytes do not depend on the
// input's key order or spacing.
func signedPayload(fields map[string]any, meta InlineAttestation) ([]byte, error) {
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("encode attestation: %w", err)
	}
	var metaFields map[string]any
	if uerr := json.Unmarshal(metaJSON, &metaFields); uerr != nil {
		return nil, fmt.Errorf("encode attestation: %w", uerr)
	}
	delete(metaFields, "signature")

	signed := make(map[string]any, len(fields))
	for k, v := range fields {
		signed[k] = v
	}
	signed[attestationField] = metaFields
	payload, err := json.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("encode snapshot for signing: %w", err)
	}
	return payload, nil
}

// GenerateKeyPair creates a new Ed25519 key pair for snapshot attestation.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key pair: %w", err)
	}
	return pub, priv, nil
}
