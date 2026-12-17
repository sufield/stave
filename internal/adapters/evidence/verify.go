package evidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/sufield/stave/internal/core/kernel"
	platformcrypto "github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// VerifyResult holds the outcome of a bundle integrity check.
type VerifyResult struct {
	ManifestValid  bool
	SignatureValid bool
	Signed         bool
	FileCount      int
	// UnlistedFiles names files in the bundle that the manifest does not
	// list. Any such file makes ManifestValid false.
	UnlistedFiles []string
}

// Verify opens a .stave-bundle tar.gz and checks:
//  1. Every file listed in manifest.json has a matching SHA-256 digest.
//  2. If publicKeyPEM is non-nil and signature.json is present, the
//     Ed25519 signature over manifest.json is valid.
func Verify(bundleData, publicKeyPEM []byte) (VerifyResult, error) {
	files, err := extractTarGz(bundleData)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("extract bundle: %w", err)
	}

	manifestJSON, ok := files["manifest.json"]
	if !ok {
		return VerifyResult{}, errors.New("bundle missing manifest.json")
	}

	var manifest bundleManifest
	if err := json.Unmarshal(manifestJSON, &manifest); err != nil {
		return VerifyResult{}, fmt.Errorf("parse manifest: %w", err)
	}

	if unlisted := unlistedFiles(manifest.Files, files); len(unlisted) > 0 {
		return VerifyResult{ManifestValid: false, FileCount: len(manifest.Files), UnlistedFiles: unlisted}, nil
	}

	valid, hashErr := verifyManifestHashes(manifest.Files, files)
	if hashErr != nil {
		return VerifyResult{}, hashErr
	}
	if !valid {
		return VerifyResult{ManifestValid: false, FileCount: len(manifest.Files)}, nil
	}

	result := VerifyResult{
		ManifestValid: true,
		FileCount:     len(manifest.Files),
	}

	sigJSON, hasSig := files["signature.json"]
	result.Signed = hasSig

	if hasSig && len(publicKeyPEM) > 0 {
		pubKey, err := platformcrypto.ParsePublicKeyPEM(publicKeyPEM)
		if err != nil {
			return VerifyResult{}, fmt.Errorf("parse public key: %w", err)
		}
		verifier, err := platformcrypto.NewVerifier(pubKey)
		if err != nil {
			return VerifyResult{}, fmt.Errorf("create verifier: %w", err)
		}

		var sig bundleSignature
		if err := json.Unmarshal(sigJSON, &sig); err != nil {
			return VerifyResult{}, fmt.Errorf("parse signature: %w", err)
		}

		//nolint:nilerr // verification failure is a valid result, signalled by SignatureValid=false
		if err := verifier.Verify(manifestJSON, kernel.Signature(sig.Signature)); err != nil {
			result.SignatureValid = false
			return result, nil
		}
		result.SignatureValid = true
	}

	return result, nil
}

func verifyManifestHashes(entries []manifestEntry, files map[string][]byte) (bool, error) {
	for _, entry := range entries {
		data, exists := files[entry.File]
		if !exists {
			return false, fmt.Errorf("manifest references missing file %q", entry.File)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != entry.SHA256 {
			return false, nil
		}
	}
	return true, nil
}

// unlistedFiles returns, sorted, the files in the bundle other than the
// manifest and its signature that the manifest does not list. Such a file
// was added after the manifest was written, so neither the digests nor
// the signature cover it.
func unlistedFiles(entries []manifestEntry, files map[string][]byte) []string {
	listed := make(map[string]bool, len(entries))
	for _, e := range entries {
		listed[e.File] = true
	}
	var out []string
	for name := range files {
		if name != "manifest.json" && name != "signature.json" && !listed[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Limits on what extractTarGz unpacks into memory. A bundle holds a few
// files (manifest, signature, assessment, summary, trace, snapshots), so
// these bound a hostile archive without rejecting a real one.
const (
	maxBundleEntries    = 64
	maxBundleTotalBytes = fsutil.DefaultMaxInputFileBytes
)

func extractTarGz(data []byte) (map[string][]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tr := tar.NewReader(gr)
	files := make(map[string][]byte)
	remaining := maxBundleTotalBytes

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if len(files) == maxBundleEntries {
			return nil, fmt.Errorf("bundle has more than %d files; a Stave bundle has fewer than 10", maxBundleEntries)
		}
		if _, dup := files[hdr.Name]; dup {
			return nil, fmt.Errorf("bundle contains %s twice", hdr.Name)
		}
		limited := io.LimitReader(tr, remaining+1)
		content, err := io.ReadAll(limited)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", hdr.Name, err)
		}
		if int64(len(content)) > remaining {
			return nil, fmt.Errorf("bundle contents exceed %d MB unpacked", maxBundleTotalBytes>>20)
		}
		remaining -= int64(len(content))
		files[hdr.Name] = content
	}

	return files, nil
}
