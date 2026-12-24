package apply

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

	appatt "github.com/sufield/stave/internal/app/attest"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/platform/fsutil"
)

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

// loadPublicKeyPEM reads an Ed25519 public key from a PEM file.
// Callers: outside this repository, in stave-grc.
func loadPublicKeyPEM(path string) (ed25519.PublicKey, error) {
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

// verifyObservationsDir verifies Ed25519 attestation on every
// observation file in a directory (the same top-level *.json files the
// loader evaluates). Status is:
//   - UNSIGNED when no file carries an attestation;
//   - VERIFIED only when every file carries one and all verify;
//   - FAILED, with an error naming the file, when any signature fails,
//     an attestation is malformed (not an object, empty signature,
//     unparseable JSON), or some files are signed and others are not.
//
// One signed file must never vouch for an added or stripped one.
func verifyObservationsDir(dir string, publicKey ed25519.PublicKey) (*evaluation.AttestationStatus, error) {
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

		verified, verErr := verifySnapshot(data, publicKey)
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

// verifySnapshot verifies an attested snapshot (JSON) against an Ed25519
// public key. It returns (true, nil) when the snapshot is unchanged since
// signing, (false, nil) when verification fails (any field was changed,
// or the signature or key does not match), or an error when the input
// cannot be parsed. It is the library entry point behind
// `stave-grc attest verify`.
// Callers: outside this repository, in stave-grc.
func verifySnapshot(snapData []byte, publicKey ed25519.PublicKey) (bool, error) {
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
