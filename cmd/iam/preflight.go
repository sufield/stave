package iam

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

type preflightOptions struct {
	PolicyPath string
	TrustPath  string
	As         string
	AccountID  string
	Format     string
	NoCompare  bool
	Watch      bool
}

func addPreflightFlags(cmd *cobra.Command, o *preflightOptions) {
	f := cmd.Flags()
	f.StringVar(&o.TrustPath, "trust", "", "trust policy of the role (enables trust checks)")
	f.StringVar(&o.As, "as", "role", "principal the policy is attached to: role, user")
	f.StringVar(&o.AccountID, "account-id", "", "account the role lives in (enables cross-account trust checks)")
	f.StringVarP(&o.Format, "format", "f", "text", "output format: text, json")
	f.BoolVar(&o.NoCompare, "no-compare", false, "don't compare with, or remember, the previous run")
	f.BoolVar(&o.Watch, "watch", false, "re-check every time the policy file is saved")
}

func (o *preflightOptions) Prepare(_ *cobra.Command) error {
	if o.PolicyPath != "-" {
		o.PolicyPath = fsutil.CleanUserPath(o.PolicyPath)
	} else if o.Watch {
		return stave.NewInputError(errors.New("--watch needs a policy file, not stdin"), //nolint:wrapcheck // carries its own fix and reason
			"Pass the policy file's path instead of -, e.g. stave iam preflight policy.json --watch.",
			"--watch re-checks when the file changes; stdin has no file to watch.")
	}
	if o.TrustPath != "" {
		o.TrustPath = fsutil.CleanUserPath(o.TrustPath)
	}
	_, err := NewRenderer(o.Format)
	return err
}

func (o *preflightOptions) config(stdin io.Reader) stave.PreflightConfig {
	cfg := stave.PreflightConfig{
		PolicyPath: o.PolicyPath,
		TrustPath:  o.TrustPath,
		As:         o.As,
		AccountID:  o.AccountID,
	}
	if o.PolicyPath == "-" {
		cfg.PolicyReader = stdin
	}
	if !o.NoCompare {
		cfg.StateDir = stave.DefaultPreflightStateDir()
	}
	return cfg
}

func runPreflight(cmd *cobra.Command, o *preflightOptions) error {
	if o.Watch {
		return watchPreflight(cmd, o)
	}
	renderer, err := NewRenderer(o.Format)
	if err != nil {
		return err
	}
	res, err := stave.Preflight(cmd.Context(), o.config(cmd.InOrStdin()))
	if err != nil {
		return err //nolint:wrapcheck // fixable errors carry their own fix and reason
	}
	if err := renderer.Render(cmd.OutOrStdout(), res); err != nil {
		return fmt.Errorf("render preflight: %w", err)
	}
	if res.HasFindings() {
		return ui.ErrViolationsFound
	}
	return nil
}

// watchPreflight re-checks whenever the policy or trust file changes, until
// interrupted. An invalid edit is reported and waited out, not fatal.
func watchPreflight(cmd *cobra.Command, o *preflightOptions) error {
	renderer, err := NewRenderer(o.Format)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	var last string
	for {
		stamp := fileStamp(o.PolicyPath) + "|" + fileStamp(o.TrustPath)
		if stamp != last {
			last = stamp
			fmt.Fprintf(out, "\n— %s —\n", time.Now().Format("15:04:05"))
			res, err := stave.Preflight(ctx, o.config(cmd.InOrStdin()))
			if err != nil {
				fmt.Fprintf(errOut, "%v\n", err)
				if fix, reason, ok := ui.FixFor(err); ok {
					fmt.Fprintf(errOut, "  Fix: %s\n  Why: %s\n", fix, reason)
				}
			} else if err := renderer.Render(out, res); err != nil {
				return fmt.Errorf("render preflight: %w", err)
			}
			fmt.Fprintln(errOut, "Watching for changes (Ctrl-C to stop)…")
		}
		select {
		case <-ctx.Done():
			return ui.ErrInterrupted
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func fileStamp(path string) string {
	if path == "" {
		return ""
	}
	st, err := os.Stat(path)
	if err != nil {
		return "missing"
	}
	return fmt.Sprintf("%d/%d", st.ModTime().UnixNano(), st.Size())
}
