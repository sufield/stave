package stave

import (
	"encoding/json"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/sufield/stave/internal/adapters/observations"
	appsanitize "github.com/sufield/stave/internal/app/sanitize"
	"github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/sanitize"
)

// SanitizeStats reports what a sanitize pass changed.
type SanitizeStats struct {
	AssetsTouched   int
	RulesApplied    int
	AccountIDHashes int
}

// IsNoOp reports whether no assets were touched during sanitization.
// Used by: stave-collect.
func (s SanitizeStats) IsNoOp() bool {
	return s.AssetsTouched == 0
}

// SanitizeSnapshot loads an observation snapshot bundle, replaces ARNs,
// account IDs, and sensitive fields with tokens (default rules, or a
// custom rules YAML when rulesPath is non-empty), and returns the
// sanitized bundle as indented JSON plus what changed. The sanitized
// snapshot remains evaluable by Apply. It is the library entry point
// behind `stave sanitize`.
//
// Tokens are keyed with a secret, so they cannot be recomputed from a
// guessed name. keyPath names a file holding that key (at least
// SanitizeKeyMinBytes bytes); runs that share a key file give the same
// token for the same name, which a series of snapshots needs so assets
// still match across them. An empty keyPath uses a random key for this
// call only.
// Used by: stave-collect.
func SanitizeSnapshot(snapshotPath, rulesPath, keyPath string) ([]byte, SanitizeStats, error) {
	key, err := loadSanitizeKey(keyPath)
	if err != nil {
		return nil, SanitizeStats{}, err
	}
	snaps, err := observations.LoadFile(snapshotPath)
	if err != nil {
		return nil, SanitizeStats{}, fmt.Errorf("load snapshot: %w", err)
	}

	// Phase 1: structural scrub — the strong engine scrubs both Assets
	// and Identities, applies profile-driven property removal, and
	// tokenizes ARNs/paths with prefix-aware sanitization.
	scrubber := sanitize.New(sanitize.WithIDSanitization(true), sanitize.WithTokenKey(key))
	for i := range snaps {
		snaps[i] = scrubber.Snapshot(snaps[i])
	}

	// Phase 2: rule-based field scrub (default: hash asset_id + account
	// IDs in property values). Custom rules layer on top.
	cfg := appsanitize.DefaultConfig()
	if rulesPath != "" {
		data, readErr := fsutil.ReadFileLimited(rulesPath)
		if readErr != nil {
			return nil, SanitizeStats{}, fmt.Errorf("read rules: %w", readErr)
		}
		if unmarshalErr := yaml.Unmarshal(data, &cfg); unmarshalErr != nil {
			return nil, SanitizeStats{}, fmt.Errorf("parse rules: %w", unmarshalErr)
		}
	}

	cfg.Token = func(v string) string { return crypto.KeyedToken(key, v) }
	res := appsanitize.Sanitize(snaps, cfg)
	bundle := observations.ObservationBundle{
		SchemaVersion: "obs.v0.1",
		Snapshots:     snaps,
	}
	out, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, SanitizeStats{}, fmt.Errorf("marshal sanitized output: %w", err)
	}
	return out, SanitizeStats{
		AssetsTouched:   res.AssetsTouched,
		RulesApplied:    res.RulesApplied,
		AccountIDHashes: res.AccountIDHashes,
	}, nil
}

// SanitizeKeyMinBytes is the smallest key file SanitizeSnapshot accepts.
const SanitizeKeyMinBytes = crypto.TokenKeyBytes

// loadSanitizeKey reads the token key from keyPath, or returns a new
// random key when keyPath is empty.
func loadSanitizeKey(keyPath string) ([]byte, error) {
	if keyPath == "" {
		return crypto.NewTokenKey(), nil
	}
	key, err := fsutil.ReadFileLimited(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read --key-file: %w", err)
	}
	if len(key) < SanitizeKeyMinBytes {
		return nil, fmt.Errorf("--key-file %s holds %d bytes; it needs at least %d random bytes. "+
			"Create one with: head -c %d /dev/urandom > %s. "+
			"The key is what keeps tokens from being recomputed from guessed names, so a short key could be guessed",
			keyPath, len(key), SanitizeKeyMinBytes, SanitizeKeyMinBytes, keyPath)
	}
	return key, nil
}
