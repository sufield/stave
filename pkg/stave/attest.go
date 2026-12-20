package stave

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	appatt "github.com/sufield/stave/internal/app/attest"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// SignSnapshot signs an observation snapshot (JSON) with an Ed25519
// private key and returns the attested snapshot as indented JSON bytes.
// The signature covers the whole snapshot (captured_at, source, assets,
// identities and every other field) and the attestation's own metadata,
// so changing any of them breaks verification. Every field of the input
// is kept. keyID, when non-empty, is recorded as attestation.key_id (a
// label; the public-key fingerprint is always derived from the key so
// verification still matches); signedAt and hostname are stamped too.
// It is the library entry point behind `stave attest sign`.
func SignSnapshot(snapData []byte, privateKey ed25519.PrivateKey, keyID, hostname string, signedAt time.Time) ([]byte, error) {
	var probe struct {
		Assets []json.RawMessage `json:"assets"`
	}
	if err := json.Unmarshal(snapData, &probe); err != nil {
		return nil, fmt.Errorf("parse snapshot: %w", err)
	}
	if len(probe.Assets) == 0 {
		return nil, errors.New("file contains no assets array — stave attest sign operates on observation snapshots, not assessment output")
	}
	out, err := appatt.SignDocument(snapData, privateKey, appatt.InlineAttestation{
		SignedAt:          signedAt.UTC().Format(time.RFC3339),
		CollectorHostname: hostname,
		CollectorVersion:  "stave-cli",
		KeyID:             keyID,
	})
	if err != nil {
		return nil, fmt.Errorf("sign snapshot: %w", err)
	}
	return out, nil
}

// VerifySnapshot verifies an attested snapshot (JSON) against an Ed25519
// public key. It returns (true, nil) when the snapshot is unchanged since
// signing, (false, nil) when verification fails (any field was changed,
// or the signature or key does not match), or an error when the input
// cannot be parsed. It is the library entry point behind
// `stave attest verify`.
func VerifySnapshot(snapData []byte, publicKey ed25519.PublicKey) (bool, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(snapData, &probe); err != nil {
		return false, fmt.Errorf("parse attested snapshot: %w", err)
	}
	if err := appatt.VerifyDocument(snapData, publicKey); err != nil {
		//nolint:nilerr // a verification failure is a valid result (tampered), signalled by the bool, not an error.
		return false, nil
	}
	return true, nil
}

// GenerateAttestKeyPair generates an Ed25519 key pair for snapshot
// attestation. It is the library entry point behind `stave attest keygen`.
func GenerateAttestKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := appatt.GenerateKeyPair()
	if err != nil {
		return nil, nil, fmt.Errorf("generate key pair: %w", err)
	}
	return pub, priv, nil
}

// LoadPrivateKeyPEM reads an Ed25519 private key from a PEM file.
func LoadPrivateKeyPEM(path string) (ed25519.PrivateKey, error) {
	keyData, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("key is not Ed25519")
	}
	return privateKey, nil
}

// SaveAttestKeyPair writes private and public keys to PEM files using
// outPrefix, refusing to overwrite existing files or write through a
// symlink. Returns the private key path, public key path, and error.
func SaveAttestKeyPair(outPrefix string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (string, string, error) {
	return SaveAttestKeyPairWith(outPrefix, pub, priv, AttestKeyWriteOptions{})
}

// AttestKeyWriteOptions controls how SaveAttestKeyPairWith writes the
// key files. The zero value refuses to overwrite and to follow symlinks.
type AttestKeyWriteOptions struct {
	Overwrite    bool // --force: replace existing key files
	AllowSymlink bool // --allow-symlink-output: write through symlinks
}

// SaveAttestKeyPairWith is SaveAttestKeyPair with explicit write
// options; `stave attest keygen` passes the global --force and
// --allow-symlink-output flags here.
func SaveAttestKeyPairWith(outPrefix string, pub ed25519.PublicKey, priv ed25519.PrivateKey, opts AttestKeyWriteOptions) (string, string, error) {
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privBytes,
	})

	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})

	privPath := outPrefix + ".pem"
	pubPath := outPrefix + ".pub"

	if err := fsutil.SafeWriteFile(privPath, privPEM, fsutil.WriteOptions{Perm: 0o600, Overwrite: opts.Overwrite, AllowSymlink: opts.AllowSymlink}); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	if err := fsutil.SafeWriteFile(pubPath, pubPEM, fsutil.WriteOptions{Perm: 0o644, Overwrite: opts.Overwrite, AllowSymlink: opts.AllowSymlink}); err != nil {
		return "", "", fmt.Errorf("write public key: %w", err)
	}

	return privPath, pubPath, nil
}

// LoadPublicKeyPEM reads an Ed25519 public key from a PEM file.
func LoadPublicKeyPEM(path string) (ed25519.PublicKey, error) {
	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("key is not Ed25519")
	}
	return pub, nil
}

// VerifyObservationsDir verifies Ed25519 attestation on every
// observation file in a directory (the same top-level *.json files the
// loader evaluates). Status is:
//   - UNSIGNED when no file carries an attestation;
//   - VERIFIED only when every file carries one and all verify;
//   - FAILED, with an error naming the file, when any signature fails,
//     an attestation is malformed (not an object, empty signature,
//     unparseable JSON), or some files are signed and others are not.
//
// One signed file must never vouch for an added or stripped one.
func VerifyObservationsDir(dir string, publicKey ed25519.PublicKey) (*evaluation.AttestationStatus, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read observations dir: %w", err)
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool {
		return e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json")
	})
	if len(entries) == 0 {
		return &evaluation.AttestationStatus{Status: evaluation.AttestationUnsigned}, nil
	}
	failed := func(format string, a ...any) (*evaluation.AttestationStatus, error) {
		return &evaluation.AttestationStatus{Status: evaluation.AttestationFailed}, fmt.Errorf(format, a...)
	}

	var lastSignedAt string
	var lastFingerprint string
	var unsigned []string
	attestedCount := 0

	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		data, readErr := fsutil.ReadFileLimited(path)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", path, readErr)
		}

		att, probeErr := probeAttestation(data)
		if probeErr != nil {
			return failed("attestation in %s is malformed: %w", entry.Name(), probeErr)
		}
		if att == nil {
			unsigned = append(unsigned, entry.Name())
			continue
		}

		verified, verErr := VerifySnapshot(data, publicKey)
		if verErr != nil {
			return failed("attestation parse error in %s: %w", entry.Name(), verErr)
		}
		if !verified {
			return failed("attestation verification failed for %s — the snapshot may have been tampered with", entry.Name())
		}

		attestedCount++
		lastSignedAt = att.SignedAt
		lastFingerprint = att.PublicKeyFingerprint.String()
	}

	if attestedCount == 0 {
		return &evaluation.AttestationStatus{Status: evaluation.AttestationUnsigned}, nil
	}
	if len(unsigned) > 0 {
		return failed("%d of %d observation files are not signed (%s) — every file evaluated with --verify-key must be signed",
			len(unsigned), len(entries), strings.Join(unsigned, ", "))
	}

	return &evaluation.AttestationStatus{
		Status:         evaluation.AttestationVerified,
		KeyFingerprint: lastFingerprint,
		SignedAt:       lastSignedAt,
	}, nil
}

// probeAttestation returns the file's inline attestation, nil when the
// file has none, or an error when an attestation field is present but
// unusable (not an object, empty signature) or the JSON does not parse.
// Treating those as "unsigned" would let a tampered file pass by
// breaking its own attestation.
func probeAttestation(data []byte) (*appatt.InlineAttestation, error) {
	var probe struct {
		Attestation json.RawMessage `json:"attestation"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("parse snapshot: %w", err)
	}
	if len(probe.Attestation) == 0 || string(probe.Attestation) == "null" {
		return nil, nil //nolint:nilnil // no attestation is a valid state, not an error.
	}
	var att appatt.InlineAttestation
	if err := json.Unmarshal(probe.Attestation, &att); err != nil {
		return nil, fmt.Errorf("attestation is not an object: %w", err)
	}
	if att.Signature == "" {
		return nil, errors.New("attestation has an empty signature")
	}
	return &att, nil
}
