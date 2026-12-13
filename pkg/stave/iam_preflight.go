package stave

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sufield/stave/internal/adapters/observations"
	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	awsiam "github.com/sufield/stave/internal/platform/providers/aws/iam"
	"github.com/sufield/stave/pkg/stave/internal/applycore"
)

// PreflightConfig configures a check of a draft IAM policy.
type PreflightConfig struct {
	PolicyPath string // permission policy (document, Statement array or one Statement); "-" reads PolicyReader
	// PolicyReader supplies the policy when PolicyPath is "-" (stdin).
	// A policy read this way has no file to remember, so it is never
	// compared with a previous run.
	PolicyReader io.Reader
	TrustPath    string // optional trust policy, for a role
	As           string // "role" (default) or "user"
	AccountID    string // optional; enables the cross-account trust checks
	// StateDir holds the previous run per policy file, for "new since
	// last run" and "fixed since last run". Empty disables the comparison.
	StateDir string
}

// PreflightFinding is one problem the policy creates.
type PreflightFinding struct {
	ControlID   string   `json:"control_id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Statements  []string `json:"statements,omitempty"` // the statements that caused it
	Remediation string   `json:"remediation,omitempty"`
}

// PreflightResult is the outcome of one preflight run.
type PreflightResult struct {
	PolicyPath string             `json:"policy"`
	Findings   []PreflightFinding `json:"findings"`
	// Undecided counts the IAM controls a policy alone can't decide
	// (they need account context: other policies, SCPs, usage data).
	Undecided int `json:"undecided_controls"`
	// Compared is false on the first run for a file (nothing to compare).
	Compared bool               `json:"compared"`
	New      []PreflightFinding `json:"new,omitempty"`
	Fixed    []PreflightFinding `json:"fixed,omitempty"`
}

// HasFindings reports whether the policy creates any problem.
func (r *PreflightResult) HasFindings() bool { return r != nil && len(r.Findings) > 0 }

// DefaultPreflightStateDir is where previous runs are kept.
func DefaultPreflightStateDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "stave", "preflight")
}

// Preflight checks a draft IAM policy without an AWS account: it derives
// the identity fields the policy determines, evaluates the IAM controls,
// and compares with the previous run of the same file.
func Preflight(ctx context.Context, cfg PreflightConfig) (*PreflightResult, error) {
	kind := cfg.As
	if kind == "" {
		kind = "role"
	}
	if kind != "role" && kind != "user" {
		return nil, contracts.NewFixableError(fmt.Errorf("--as %q is not supported", cfg.As),
			"Use --as role (the default) or --as user.",
			"preflight checks the policy as attached to that kind of principal; the IAM controls differ for roles and users.")
	}
	if cfg.TrustPath != "" && kind != "role" {
		return nil, contracts.NewFixableError(errors.New("--trust given with --as user"),
			"Drop --trust, or check the policy --as role.",
			"only roles have a trust policy; a user is signed in to directly.")
	}

	var perms awsiam.PolicyDocument
	var err error
	if cfg.PolicyPath == "-" {
		perms, err = readPolicyFrom(cfg.PolicyReader)
		cfg.StateDir = ""
	} else {
		perms, err = readPolicy(cfg.PolicyPath, "policy")
	}
	if err != nil {
		return nil, err
	}
	var trust *awsiam.PolicyDocument
	if cfg.TrustPath != "" {
		t, terr := readPolicy(cfg.TrustPath, "trust policy")
		if terr != nil {
			return nil, terr
		}
		trust = &t
	}

	proj := projectPolicy(kind, perms, trust, cfg.AccountID)
	report, err := evaluatePreflight(ctx, kind, cfg, proj)
	if err != nil {
		return nil, err
	}

	res := &PreflightResult{PolicyPath: cfg.PolicyPath, Findings: []PreflightFinding{}}
	if cfg.PolicyPath == "-" {
		res.PolicyPath = "stdin"
	}
	for i := range report.Findings {
		res.Findings = append(res.Findings, toPreflightFinding(&report.Findings[i], proj))
	}
	slices.SortFunc(res.Findings, func(a, b PreflightFinding) int { return strings.Compare(a.ControlID, b.ControlID) })
	res.Undecided = len(report.IndeterminateFindings)

	if cfg.StateDir != "" {
		if err := compareWithPrevious(res, cfg); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func readPolicyFrom(r io.Reader) (awsiam.PolicyDocument, error) {
	if r == nil {
		return awsiam.PolicyDocument{}, errors.New("preflight: PolicyPath is \"-\" but PolicyReader is nil")
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return awsiam.PolicyDocument{}, fmt.Errorf("read policy from stdin: %w", err)
	}
	return parsePolicyInput(data, "policy", "from stdin")
}

func readPolicy(path, what string) (awsiam.PolicyDocument, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user names the policy file to check
	if err != nil {
		return awsiam.PolicyDocument{}, contracts.NewFixableError(fmt.Errorf("read %s %s: %w", what, path, err),
			"Check the path; pass the "+what+" file as written, e.g. policy.json.",
			"preflight reads the policy from that file.")
	}
	return parsePolicyInput(data, what, path)
}

// evaluatePreflight runs the IAM controls over a one-asset snapshot held in
// memory; nothing is written and no other program runs.
func evaluatePreflight(ctx context.Context, kind string, cfg PreflightConfig, proj policyProjection) (*evaluation.ComplianceReport, error) {
	acct := cfg.AccountID
	if acct == "" {
		acct = "000000000000"
	}
	name := strings.TrimSuffix(filepath.Base(cfg.PolicyPath), filepath.Ext(cfg.PolicyPath))
	if cfg.PolicyPath == "-" {
		name = "stdin"
	}
	now := time.Now().UTC().Truncate(time.Second)
	snap := map[string]any{
		"schema_version": "obs.v0.1",
		"captured_at":    now.Format(time.RFC3339),
		"source":         "local",
		"generated_by": map[string]any{
			"source_type": "stave-iam-preflight",
			"tool":        "stave iam preflight",
		},
		"assets": []any{map[string]any{
			"id":         fmt.Sprintf("arn:aws:iam::%s:%s/%s", acct, kind, name),
			"type":       "aws_iam_" + kind,
			"vendor":     "aws",
			"properties": map[string]any{"identity": proj.identity},
		}},
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("preflight: encode snapshot: %w", err)
	}
	repo, err := observations.NewStdinObservationLoader(nil, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("preflight: %w", err)
	}

	r, err := applycore.Run(ctx, applycore.Inputs{
		SnapshotsDir:    "-",
		ObservationRepo: repo,
		EvalTime:        now,
		ControlIDPrefix: "CTL.IAM.",
		SkipChains:      true,
	})
	if err != nil {
		return nil, fmt.Errorf("preflight: evaluate: %w", err)
	}
	return r.Report, nil
}

func toPreflightFinding(f *evaluation.Finding, proj policyProjection) PreflightFinding {
	out := PreflightFinding{
		ControlID: string(f.ControlID),
		Name:      f.ControlName,
		Severity:  f.ControlSeverity.String(),
	}
	for _, m := range f.Evidence.Misconfigurations {
		for _, s := range proj.sources[m.Property.String()] {
			if !slices.Contains(out.Statements, s) {
				out.Statements = append(out.Statements, s)
			}
		}
	}
	if f.ControlRemediation != nil {
		out.Remediation = strings.TrimSpace(f.ControlRemediation.Action)
		if out.Remediation == "" {
			out.Remediation = strings.TrimSpace(f.ControlRemediation.Description)
		}
	}
	return out
}

// compareWithPrevious fills New and Fixed from the last run of the same
// file (by absolute path), then saves this run.
func compareWithPrevious(res *PreflightResult, cfg PreflightConfig) error {
	abs, err := filepath.Abs(cfg.PolicyPath)
	if err != nil {
		abs = cfg.PolicyPath
	}
	sum := sha256.Sum256([]byte(abs + "\x00" + cfg.As + "\x00" + cfg.TrustPath))
	statePath := filepath.Join(cfg.StateDir, hex.EncodeToString(sum[:])+".json")

	//nolint:gosec // G304: statePath is under Stave's own cache dir, named by a hash
	if data, rerr := os.ReadFile(statePath); rerr == nil {
		var prev []PreflightFinding
		if json.Unmarshal(data, &prev) == nil {
			res.Compared = true
			res.New = missingFrom(res.Findings, prev)
			res.Fixed = missingFrom(prev, res.Findings)
		}
	}

	data, err := json.Marshal(res.Findings)
	if err != nil {
		return fmt.Errorf("preflight: encode state: %w", err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("preflight: create state dir: %w", err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		return fmt.Errorf("preflight: save run: %w", err)
	}
	return nil
}

// missingFrom returns the findings in a whose control is not in b. A
// finding is identified by its control: the asset is always this policy.
func missingFrom(a, b []PreflightFinding) []PreflightFinding {
	var out []PreflightFinding
	for i := range a {
		if !slices.ContainsFunc(b, func(f PreflightFinding) bool { return f.ControlID == a[i].ControlID }) {
			out = append(out, a[i])
		}
	}
	return out
}

// NewInputError returns an input error (exit 2) that tells the user the
// specific fix and why it is needed. For CLI commands, which reach core
// types only through this package.
func NewInputError(err error, fix, reason string) error {
	return contracts.NewFixableError(err, fix, reason)
}
