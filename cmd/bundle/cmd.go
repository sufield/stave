// Package bundle implements the 'stave bundle' command for generating
// portable, cryptographically sealed evidence archives that can be
// transferred across air-gap boundaries to GRC platforms.
package bundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

type options struct {
	ControlsDir     string
	ObservationsDir string
	MaxUnsafe       string
	SignKeyPath     string
	OutputPath      string
	IncludeASFF     bool
	ASFFAccountID   string
	ASFFRegion      string
}

const (
	asffAccountFlag = "asff-account"
	asffRegionFlag  = "asff-region"
)

// NewCmd constructs the top-level bundle command.
func NewCmd() *cobra.Command {
	opts := &options{}

	cmd := &cobra.Command{
		Use:   "bundle",
		Short: "Generate a sealed evidence bundle for air-gap GRC integration",
		Long: `Bundle runs a full assessment and packages the results into a
portable, cryptographically sealed evidence archive (.stave-bundle).
The bundle contains the assessment, logic trace, pruned resource
snapshots, and a SHA-256 manifest — optionally signed with an Ed25519
private key.

This enables air-gapped environments to produce verifiable compliance
evidence that can be transferred to GRC platforms (Vanta, Drata,
ServiceNow) via data diode or manual transfer.

Inputs:
  --controls, -i     Path to control definitions directory
  --observations, -o Path to observation snapshots directory
  --sign-key         Path to Ed25519 private key PEM for signing
  --output           Output file path (default: evidence-<timestamp>.stave-bundle)
  --include-asff     Include ASFF-formatted findings for Security Hub integration
  --asff-account     12-digit AWS account ID for the ASFF ProductArn
                     (default: $AWS_ACCOUNT_ID, then finding asset ARNs)
  --asff-region      AWS region for the ASFF ProductArn
                     (default: $AWS_REGION, then finding asset ARNs)

Outputs:
  .stave-bundle      Tar.gz archive with assessment, trace, snapshots, manifest
  <output>.asff.json ASFF findings, when --include-asff is set

Exit Codes:
  0   Bundle created, no violations
  2   Input or configuration error (including an ASFF account/region
      that is malformed or cannot be resolved)
  3   Bundle created with violations
  4   Internal error
  5   Bundle created, no violations, but the assessment has data gaps
      (indeterminate controls or assets no control evaluated)`,
		Example: `  stave bundle --controls ./controls --observations ./observations
  stave bundle -i ./controls -o ./observations --sign-key audit-private.pem
  stave bundle -i ./controls -o ./observations --include-asff --output evidence.stave-bundle
  stave bundle -i ./controls -o ./observations --include-asff --asff-account 123456789012 --asff-region us-east-1`,
		Args:          cobra.NoArgs,
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return opts.prepareASFF(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return run(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)
		},
	}

	cmd.Flags().StringVarP(&opts.ControlsDir, "controls", "i", "", "Path to control definitions directory (default: embedded catalog)")
	cmd.Flags().StringVarP(&opts.ObservationsDir, "observations", "o", "observations", "Path to observation snapshots directory")
	cmd.Flags().StringVar(&opts.MaxUnsafe, "max-unsafe", "168h", "Maximum allowed unsafe duration")
	cmd.Flags().StringVar(&opts.SignKeyPath, "sign-key", "", "Path to Ed25519 private key PEM for signing")
	cmd.Flags().StringVar(&opts.OutputPath, "output", "", "Output file path")
	cmd.Flags().BoolVar(&opts.IncludeASFF, "include-asff", false, "Include ASFF-formatted findings")
	cmd.Flags().StringVar(&opts.ASFFAccountID, asffAccountFlag, "", "12-digit AWS account ID for the ASFF ProductArn (default: $AWS_ACCOUNT_ID, then finding ARNs)")
	cmd.Flags().StringVar(&opts.ASFFRegion, asffRegionFlag, "", "AWS region for the ASFF ProductArn (default: $AWS_REGION, then finding ARNs)")

	cmd.AddCommand(newAuditCmd())
	cmd.AddCommand(newVerifyCmd())

	return cmd
}

// prepareASFF validates the ASFF identity flags before the (slow)
// self-assessment runs, so a typo fails in milliseconds, not minutes.
func (o *options) prepareASFF(cmd *cobra.Command) error {
	if !o.IncludeASFF {
		for _, name := range []string{asffAccountFlag, asffRegionFlag} {
			if cmd.Flags().Changed(name) {
				return &ui.UserError{Err: fmt.Errorf("--%s requires --include-asff", name)}
			}
		}
		return nil
	}
	account, region, err := cmdutil.ResolveASFFIdentity(o.ASFFAccountID, o.ASFFRegion, asffAccountFlag, asffRegionFlag)
	if err != nil {
		return err //nolint:wrapcheck // already a ui.UserError (exit 2).
	}
	o.ASFFAccountID, o.ASFFRegion = account, region
	return nil
}

func run(ctx context.Context, _, stderr io.Writer, opts *options) error {
	if err := checkInputDirs(opts); err != nil {
		return err
	}

	// Resolve output path.
	outputPath := opts.OutputPath
	if outputPath == "" {
		outputPath = fmt.Sprintf("evidence-%s.stave-bundle", time.Now().UTC().Format("20060102T150405Z"))
	}

	// Run assessment via self-invocation.
	binary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}

	fmt.Fprintf(stderr, "Running assessment...\n")
	assessmentJSON, applyExit, err := runAssessment(ctx, binary, opts)
	if err != nil {
		return fmt.Errorf("assessment: %w", err)
	}

	// Load signing key if provided.
	var privateKeyPEM []byte
	if opts.SignKeyPath != "" {
		keyData, readErr := fsutil.ReadFileLimited(fsutil.CleanUserPath(opts.SignKeyPath))
		if readErr != nil {
			return fmt.Errorf("read signing key: %w", readErr)
		}
		privateKeyPEM = keyData
	}

	// Assemble the bundle (parse + snapshot load/prune + tar.gz + sign +
	// optional ASFF) behind the facade; the command owns the file writes.
	fmt.Fprintf(stderr, "Packaging evidence bundle...\n")
	var asffID *stave.ASFFIdentity
	if opts.IncludeASFF {
		asffID = &stave.ASFFIdentity{AccountID: opts.ASFFAccountID, Region: opts.ASFFRegion}
	}
	res, err := stave.BuildEvidenceBundleWithASFF(ctx, assessmentJSON, opts.ObservationsDir, privateKeyPEM, asffID)
	if err != nil {
		if errors.Is(err, stave.ErrMissingASFFIdentity) {
			return cmdutil.ASFFIdentityError(err, asffAccountFlag, asffRegionFlag) //nolint:wrapcheck // already a displayable ui.UserError (exit 2).
		}
		return err //nolint:wrapcheck // facade already wrapped ("build bundle"); preserve exit 4.
	}

	if writeErr := fsutil.SafeWriteFile(outputPath, res.BundleData, fsutil.ConfigWriteOpts()); writeErr != nil {
		return fmt.Errorf("write bundle: %w", writeErr)
	}

	if opts.IncludeASFF {
		asffPath := outputPath + ".asff.json"
		if writeErr := fsutil.SafeWriteFile(asffPath, res.ASFFData, fsutil.ConfigWriteOpts()); writeErr != nil {
			return fmt.Errorf("write ASFF: %w", writeErr)
		}
		fmt.Fprintf(stderr, "ASFF output: %s\n", asffPath)
	}

	signed := "unsigned"
	if len(privateKeyPEM) > 0 {
		signed = "signed"
	}
	fmt.Fprintf(stderr, "Bundle created (%s): %s\n", signed, outputPath)
	fmt.Fprintf(stderr, "  %d violations, %d chain findings\n", res.Violations, res.ChainFindings)

	if res.HasViolations() {
		return ui.ErrViolationsFound
	}
	if applyExit == applyExitDataGaps {
		fmt.Fprintln(stderr, "  The assessment has data gaps: some controls could not be evaluated because "+
			"a field was missing, or some assets were not evaluated by any control. The bundle's "+
			"assessment lists them under indeterminate and unevaluated_assets, so a reader can see "+
			"what the clean result does not cover.")
		return ui.ErrIndeterminateOnly
	}
	return nil
}

// checkInputDirs verifies the input directories exist before the
// self-assessment runs. An empty ControlsDir means "embedded catalog"
// (the documented default), so it is not checked. A missing directory is
// a user input error (exit 2), not an internal failure.
func checkInputDirs(opts *options) error {
	if opts.ControlsDir != "" {
		if _, err := os.Stat(opts.ControlsDir); err != nil {
			return &ui.UserError{Err: fmt.Errorf("controls directory: %w", err)}
		}
	}
	if _, err := os.Stat(opts.ObservationsDir); err != nil {
		return &ui.UserError{Err: fmt.Errorf("observations directory: %w", err)}
	}
	return nil
}

// assessmentArgs builds the `stave apply` argv for the self-assessment.
// --controls is passed only when set: omitting it lets apply use the
// embedded catalog, matching this command's documented default (passing
// --controls "" would instead point apply at an empty path).
func assessmentArgs(opts *options, evalTime time.Time) []string {
	args := []string{"apply"}
	if opts.ControlsDir != "" {
		args = append(args, "--controls", opts.ControlsDir)
	}
	return append(args,
		"--observations", opts.ObservationsDir,
		"--max-unsafe", opts.MaxUnsafe,
		"--eval-time", evalTime.UTC().Format(time.RFC3339),
		"--format", "json",
	)
}

// Exit codes from `stave apply` that mean a complete assessment.
const (
	applyExitClean      = 0
	applyExitViolations = 3
	applyExitDataGaps   = 5 // no violations, but indeterminate or unevaluated results
)

// assessmentComplete reports whether an apply exit code means the
// assessment ran to completion, so its output is safe to bundle.
// Other codes (2 input error, 4 internal error, 6 attestation failed,
// 130 SIGINT) mean it did not.
func assessmentComplete(exitCode int) bool {
	switch exitCode {
	case applyExitClean, applyExitViolations, applyExitDataGaps:
		return true
	}
	return false
}

func runAssessment(ctx context.Context, binary string, opts *options) ([]byte, int, error) {
	args := assessmentArgs(opts, time.Now())

	cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec // binary is os.Executable()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, 0, fmt.Errorf("exec assessment: %w", runErr)
		}
	}
	if !assessmentComplete(exitCode) {
		return nil, exitCode, fmt.Errorf("assessment failed (exit %d): %s", exitCode, stderr.String())
	}

	if stdout.Len() == 0 {
		return nil, exitCode, fmt.Errorf("no assessment output: %s", stderr.String())
	}
	return stdout.Bytes(), exitCode, nil
}
