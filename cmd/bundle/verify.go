package bundle

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

func newVerifyCmd() *cobra.Command {
	var bundlePath, keyPath string
	var requireSignature bool

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify the integrity of a sealed evidence bundle",
		Long: `Verify a .stave-bundle archive's manifest digests and optional
Ed25519 signature. A file in the bundle that the manifest does not list
fails verification, because no digest or signature covers it. A bundle
that unpacks to more than 256 MB, or holds more than 64 files, is
rejected as invalid input before it is checked.

Inputs:
  --bundle PATH            Path to .stave-bundle archive (required)
  --public-key PATH        Path to Ed25519 public key PEM (optional)
  --require-signature      Fail (exit 3) unless the bundle carries a signature
                           that verifies against --public-key (requires --public-key)

Outputs:
  stdout              Verification result

Exit Codes:
  0   Verification passed
  2   Invalid input, including a bundle over the size or file limits
  3   Verification failed`,
		Example: `  stave bundle verify --bundle evidence.stave-bundle
  stave bundle verify --bundle evidence.stave-bundle --public-key audit.pub
  stave bundle verify --bundle evidence.stave-bundle --public-key audit.pub --require-signature`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runVerify(cmd.OutOrStdout(), bundlePath, keyPath, requireSignature)
		},
	}

	cmd.Flags().StringVar(&bundlePath, "bundle", "", "Path to .stave-bundle archive (required)")
	cmd.Flags().StringVar(&keyPath, "public-key", "", "Path to Ed25519 public key PEM")
	cmd.Flags().BoolVar(&requireSignature, "require-signature", false, "Fail unless the bundle's signature verifies against --public-key (requires --public-key)")
	cliflags.MustMarkRequired(cmd, "bundle")

	return cmd
}

func runVerify(stdout io.Writer, bundlePath, keyPath string, requireSignature bool) error {
	// A signature is only proof once it is checked against a key. Without
	// --public-key, any bundle with a file named signature.json would
	// pass, including one whose files and manifest were rewritten.
	if requireSignature && keyPath == "" {
		return &ui.UserError{Err: errors.New("--require-signature needs --public-key: " +
			"pass the signer's public key PEM (for example --public-key audit.pub), " +
			"because a signature proves nothing until it is checked against the key that made it")}
	}
	bundleData, err := fsutil.ReadFileLimited(fsutil.CleanUserPath(bundlePath))
	if err != nil {
		return &ui.UserError{Err: fmt.Errorf("read bundle: %w", err)}
	}

	var publicKeyPEM []byte
	if keyPath != "" {
		pem, readErr := fsutil.ReadFileLimited(keyPath)
		if readErr != nil {
			return &ui.UserError{Err: fmt.Errorf("read public key: %w", readErr)}
		}
		publicKeyPEM = pem
	}

	result, err := stave.VerifyEvidenceBundle(bundleData, publicKeyPEM)
	if err != nil {
		return &ui.UserError{Err: err}
	}

	if len(result.UnlistedFiles) > 0 {
		fmt.Fprintf(stdout, "Bundle verification failed: files not listed in the manifest: %s. No digest or signature covers them.\n",
			strings.Join(result.UnlistedFiles, ", "))
		return ui.ErrViolationsFound
	}

	if !result.ManifestValid {
		fmt.Fprintf(stdout, "Bundle verification failed: manifest digests do not match (%d files checked)\n", result.FileCount)
		return ui.ErrViolationsFound
	}

	if result.Signed && keyPath != "" && !result.SignatureValid {
		fmt.Fprintf(stdout, "Bundle verification failed: signature invalid (%d files, manifest digests OK)\n", result.FileCount)
		return ui.ErrViolationsFound
	}

	if requireSignature && !result.Signed {
		fmt.Fprintf(stdout, "Bundle verification failed: bundle is unsigned (--require-signature)\n")
		return ui.ErrViolationsFound
	}

	if result.Signed && keyPath == "" {
		fmt.Fprintf(stdout, "Bundle manifest verified (%d files). Bundle is signed but no --public-key provided; signature not checked.\n", result.FileCount)
		return nil
	}

	if result.Signed {
		fmt.Fprintf(stdout, "Bundle verified: manifest digests and signature valid (%d files)\n", result.FileCount)
	} else {
		fmt.Fprintf(stdout, "Bundle verified: manifest digests valid, unsigned (%d files)\n", result.FileCount)
	}
	return nil
}
