package apply

import (
	"errors"

	"github.com/sufield/stave/cmd/cmdutil/compose"

	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/cmdctx"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/platform/metadata"
)

// resolveEnvVarDefaults fills shared flag values from STAVE_* environment
// variables when the user did not set them explicitly on the command line.
// Precedence: CLI flag > env var > default.
func (o *SharedOptions) resolveEnvVarDefaults(cmd *cobra.Command) {
	o.Format = cmdutil.OutputFormat(cliflags.ResolveFormatEnv(cmd, string(o.Format)))
	o.ObservationsDir = cliflags.ResolveObservationsEnv(cmd, o.ObservationsDir)
	o.EvalTimeRaw = cliflags.ResolveEvalTimeEnv(cmd, o.EvalTimeRaw)
	o.MaxUnsafeDuration = cliflags.ResolveMaxUnsafeEnv(cmd, o.MaxUnsafeDuration)
}

// SharedOptions contains flags common to both plan and apply.
type SharedOptions struct {
	Controls          compose.ControlFlags
	ObservationsDir   string
	MaxUnsafeDuration string
	EvalTimeRaw       string
	Format            cmdutil.OutputFormat
	Packs             []string // --pack: scope evaluation to one or more concern packs
	Services          []string // --services: scope evaluation to controls for these AWS services
	AllStaged         bool     // --all: evaluate the full catalog, output grouped per service then compound
	ExcludeLifecycle  []string // --exclude-lifecycle: drop controls with these lifecycle statuses

	// formatSet / obsSet track whether the respective flag was explicitly
	// set by the user. Both are derived from Cobra in PreRunE and read
	// thereafter as plain data; downstream code never calls
	// cmd.Flags().Changed() itself.
	formatSet bool
	obsSet    bool

	// spec is the resolved --controls / --exclude-controls.
	spec compose.ControlSpec
}

func (o *SharedOptions) bindCommon(cmd *cobra.Command, defaultFormat cmdutil.OutputFormat) {
	f := cmd.Flags()
	o.Controls.Register(cmd, true)

	f.StringVarP(&o.ObservationsDir, "observations", "o", "observations", "Path to observation snapshots directory")
	f.StringArrayVar(&o.Packs, "pack", nil, "Scope evaluation to a concern pack (repeatable). Example: stave apply --pack entropy -o snapshot/")
	f.StringSliceVar(&o.Services, "services", nil, "Scope evaluation to controls for these AWS services (comma-separated). Example: stave apply --services iam,s3 -o snapshot/")
	f.BoolVar(&o.AllStaged, "all", false, "Evaluate the full catalog and print findings grouped per service, then compound, then a summary")
	f.StringSliceVar(&o.ExcludeLifecycle, "exclude-lifecycle", nil, "Exclude controls with these lifecycle statuses (e.g. eol,sunset)")
	f.StringVar(&o.MaxUnsafeDuration, "max-unsafe", "", cliflags.WithDynamicDefaultHelp("Maximum allowed unsafe duration"))
	f.StringVar(&o.EvalTimeRaw, "eval-time", "", "Evaluation reference timestamp (RFC3339). Durations and temporal risk are measured against this time. Defaults to wall clock.")
	o.Format = defaultFormat
	f.VarP(&o.Format, "format", "f", "Output format (text, json, or sarif)")
}

func (o *SharedOptions) normalize() {
	o.ObservationsDir = fsutil.CleanUserPath(o.ObservationsDir)
}

// HasScoping reports whether evaluation is scoped to specific packs or services.
func (o *SharedOptions) HasScoping() bool {
	return o != nil && (len(o.Packs) > 0 || len(o.Services) > 0)
}

// Options configuration for the apply command.
type Options struct {
	SharedOptions
	AcknowledgmentFile string
	IntegrityManifest  string
	IntegrityPublicKey string
	TracePath          string
	SARIFBaseline      string
	AssertRecent       string
	FreshnessThreshold string
	SkipFreshness      bool
	Verbose            bool
	IncludeAtomic      bool   // --include-atomic: show per-control findings alongside compound
	FindingsOnly       bool   // --findings-only: show only confirmed findings, suppress indeterminate
	IndeterminateOnly  bool   // --indeterminate-only: show only indeterminate results, suppress findings
	VerifyKey          string // --verify-key: Ed25519 public key PEM for snapshot attestation verification
	RequireSigned      bool   // --require-signed: refuse to evaluate unsigned snapshots
}

// Prepare resolves environment/config defaults, normalizes paths,
// and validates flags. Called from PreRunE — the single method that
// connects all Options fields into one cohesive pipeline.
func (o *Options) Prepare(cmd *cobra.Command) error {
	o.formatSet = cmd.Flags().Changed("format")
	o.obsSet = cmd.Flags().Changed("observations")
	spec, err := o.Controls.Spec(cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	}
	o.spec = spec
	o.normalize()
	o.resolveEnvVarDefaults(cmd)
	return o.validate()
}

func (o *Options) normalize() {
	o.SharedOptions.normalize()
	o.AcknowledgmentFile = fsutil.CleanUserPath(o.AcknowledgmentFile)
	o.IntegrityManifest = fsutil.CleanUserPath(o.IntegrityManifest)
	o.IntegrityPublicKey = fsutil.CleanUserPath(o.IntegrityPublicKey)
	o.SARIFBaseline = fsutil.CleanUserPath(o.SARIFBaseline)
	o.VerifyKey = fsutil.CleanUserPath(o.VerifyKey)
}

// NewApplyCmd constructs the apply command.
func NewApplyCmd() *cobra.Command {
	opts := &Options{}

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Run control evaluation after plan checks pass",
		Long: `Apply executes control evaluation and produces safety findings.

Inputs:
  --controls, -i            Control sources: a control directory or "builtin"
                            (repeatable or comma-separated; default: builtin)
  --exclude-controls        Control IDs to leave out of the run (comma-separated)
  --observations, -o        Path to observation snapshots directory (default: observations)
  --pack                    Scope evaluation to a concern pack's controls (repeatable;
                            see "stave plan --packs")
  --services                Scope evaluation to controls for these AWS services
                            (comma-separated, e.g. iam,s3 — see "stave plan")
  --all                     Evaluate the full catalog; print findings grouped per
                            service, then compound, then a summary
  --max-unsafe              Maximum allowed unsafe duration; 0 allows no time (default: STAVE_MAX_UNSAFE, else 7d)
  --eval-time                     Evaluation reference timestamp (RFC3339) for deterministic output
  --format, -f              Output format: text, json, or sarif (default: text)
  --acknowledgment-file     Acceptance file written by "stave exempt": acknowledgments,
                            exceptions and asset exemptions

Outputs:
  stdout                    Evaluation findings (JSON, text, or SARIF)
  stderr                    Progress and diagnostic messages

Exit Codes:
  0   - Evaluation completed with no violations
  2   - Invalid input or configuration error
  3   - Violations found
  4   - Internal error
  5   - No violations, but data gaps exist: indeterminate controls, or assets no control evaluated
  6   - Attestation verification failed (tampered or unsigned when required)
  130 - Interrupted (SIGINT)

Remediation scope:
  Stave produces findings with structured remediation data
  (a declarative fix plan in findings[].fix_plan,
  property-level changes in findings[].remediation_context.changes,
  AI-prompt-ready context in findings[].remediation_context). It
  does NOT execute remediation. Pipe apply output to downstream
  tooling — AI prompts, CI/CD pipelines, ticket systems — for fix
  generation. There is no --apply-fixes flag and no auto-fix mode;
  the boundary is the data, not the change.` + metadata.OfflineHelpSuffix,
		Example: `  # Standard evaluation
  stave apply --controls ./controls --observations ./obs --format json

  # Scope evaluation to one concern pack
  stave apply --pack entropy --observations ./obs

  # Apply acknowledgments, exceptions and exemptions from "stave exempt"
  stave apply --observations ./obs --acknowledgment-file stave-acknowledgments.yaml`,
		Args:    cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error { return opts.Prepare(cmd) },
		RunE: func(cmd *cobra.Command, _ []string) error {
			cs := cobraState{
				Logger:      cmdctx.LoggerFromCmd(cmd),
				Stdout:      cmd.OutOrStdout(),
				Stderr:      cmd.ErrOrStderr(),
				Stdin:       cmd.InOrStdin(),
				GlobalFlags: cliflags.GetGlobalFlags(cmd),
			}
			return runApply(cmd.Context(), opts, cs)
		},
		Annotations:   map[string]string{cmdutil.AnnotationSanitizeAware: "true"},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// Default to text format: first-time human users running `stave apply`
	// without flags should see a readable summary, not a wall of JSON.
	// Scripted callers explicitly pass `--format json` (every test, demo,
	// and CI invocation already does), so flipping the default is safe
	// for the existing suite.
	opts.bindCommon(cmd, cmdutil.FormatText)
	opts.bindApplySpecific(cmd)
	markMutuallyExclusive(cmd)
	// Completion registration is best-effort — if it fails, help output
	// loses tab completion but the command still works.
	_ = cmd.RegisterFlagCompletionFunc("format", cliflags.CompleteFixed(cliflags.FormatsTextJSONSARIF...))

	return cmd
}

func (o *Options) bindApplySpecific(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.AcknowledgmentFile, "acknowledgment-file", "", "Path to the acceptance file written by stave exempt (acknowledgments, exceptions, exemptions)")
	f.StringVar(&o.IntegrityManifest, "integrity-manifest", "", "Path to manifest JSON containing expected hashes")
	f.StringVar(&o.IntegrityPublicKey, "integrity-public-key", "", "Path to Ed25519 public key for signed manifests")
	f.StringVar(&o.TracePath, "trace", "", "Write full step-by-step audit trace to file. Every finding already emits a compact reasoning_trace inline (rendered as prose in text output, as raw DSL in JSON/SARIF); this flag writes the full Assessment.Steps[] superset to a separate file for users who want the precise predicate-DSL form or per-step timing.")
	f.StringVar(&o.SARIFBaseline, "baseline", "", "SARIF baseline file for baseline state comparison")
	f.StringVar(&o.AssertRecent, "assert-recent", "", "Fail if no snapshot newer than this duration (e.g. 48h)")
	f.StringVar(&o.FreshnessThreshold, "freshness-threshold", "24h", "Snapshot age beyond which finding confidence is downgraded to LOW (e.g. 24h, 168h)")
	f.BoolVar(&o.SkipFreshness, "skip-freshness", false, "Disable snapshot freshness qualification (all findings report original confidence)")
	f.BoolVarP(&o.Verbose, "verbose", "v", false, "Show full evidence, reasoning, and remediation for each finding")
	f.BoolVar(&o.IncludeAtomic, "include-atomic", false, "Include per-control (atomic) findings in output (default: compound findings only)")
	f.BoolVar(&o.FindingsOnly, "findings-only", false, "Show only confirmed findings, suppress indeterminate results")
	f.BoolVar(&o.IndeterminateOnly, "indeterminate-only", false, "Show only indeterminate results, suppress confirmed findings")
	f.StringVar(&o.VerifyKey, "verify-key", "", "Path to Ed25519 public key PEM for snapshot attestation verification")
	f.BoolVar(&o.RequireSigned, "require-signed", false, "Refuse to evaluate unsigned (unattested) snapshots")
}

func (o *Options) validate() error {
	if o.RequireSigned && o.VerifyKey == "" {
		return &ui.UserError{Err: errors.New("--require-signed requires --verify-key (the public key is needed to verify attestation)")}
	}
	return nil
}

// markMutuallyExclusive registers flag groups that cannot be combined.
func markMutuallyExclusive(cmd *cobra.Command) {
	cmd.MarkFlagsMutuallyExclusive("findings-only", "indeterminate-only")
}
