package apply

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/sufield/stave/cmd/cmdutil/dircheck"
	"github.com/sufield/stave/internal/cli/ui"
)

// Resolve transforms raw CLI options into a RunConfig.
// Pure function — reads from o and cs, writes nothing.
func Resolve(o *Options, _ cobraState) (RunConfig, error) {
	observationsDir := o.ObservationsDir
	// Integrity flag validation: CLI flag checks (public-key needs a
	// manifest, the manifest is incompatible with stdin, both paths must
	// exist), validated before the evaluation progress span.
	if err := validateIntegrityFlags(o.IntegrityManifest, o.IntegrityPublicKey, observationsDir); err != nil {
		return RunConfig{}, err
	}
	if observationsDir != "-" {
		if err := dircheck.ValidateFlagDir(cmp.Or(o.obsSource, "--observations"), observationsDir, ui.ErrHintObservationsNotAccessible); err != nil {
			return RunConfig{}, fmt.Errorf("validate observations directory: %w", err)
		}
	}
	return RunConfig{Controls: o.spec, ObservationsDir: observationsDir}, nil
}

// validateIntegrityFlags reproduces the pre-facade integrity checks that lived
// in appeval.Options.Validate (removed with parseDomainOptions): the public key
// requires a manifest, the manifest is incompatible with stdin observations,
// and both paths, when set, must reference existing files. These are CLI flag
// validations — they stay command-side and surface as input errors (exit 2),
// matching the original messages byte-for-byte.
func validateIntegrityFlags(manifest, publicKey, observationsDir string) error {
	manifest = strings.TrimSpace(manifest)
	publicKey = strings.TrimSpace(publicKey)

	if publicKey != "" && manifest == "" {
		return &ui.UserError{Err: errors.New("integrity-public-key requires integrity-manifest")}
	}
	if observationsDir == "-" && manifest != "" {
		return &ui.UserError{Err: errors.New("integrity-manifest cannot be used with observations - (stdin mode)")}
	}
	if err := validateIntegrityFilePath(manifest, "integrity-manifest"); err != nil {
		return &ui.UserError{Err: err}
	}
	if err := validateIntegrityFilePath(publicKey, "integrity-public-key"); err != nil {
		return &ui.UserError{Err: err}
	}
	return nil
}

// validateIntegrityFilePath mirrors appeval.validateFilePath: a non-empty flag
// value must reference an existing regular file, distinguishing not-found,
// permission, and is-a-directory cases.
func validateIntegrityFilePath(path, flag string) error {
	if path == "" {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%s not found at path %q", flag, path)
		}
		if os.IsPermission(err) {
			return fmt.Errorf("%s not readable at path %q (check file permissions)", flag, path)
		}
		return fmt.Errorf("cannot access %s at path %q: %w", flag, path, err)
	}
	if fi.IsDir() {
		return fmt.Errorf("%s must be a file, got directory %q", flag, path)
	}
	return nil
}
