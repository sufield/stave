package cmd

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"runtime/pprof"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/cmdctx"
	predicates "github.com/sufield/stave/internal/adapters/predicate"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation/exposure"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/platform/logging"
)

// bootstrapPhase is a named step in the bootstrap pipeline.
type bootstrapPhase struct {
	Name string
	Run  func(cmd *cobra.Command) error
}

// bootstrap runs as PersistentPreRunE on every command.
// It executes a declared pipeline of phases in order.
func (a *App) bootstrap(cmd *cobra.Command, _ []string) error {
	for _, p := range a.bootstrapPipeline() {
		if err := p.Run(cmd); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) bootstrapPipeline() []bootstrapPhase {
	return []bootstrapPhase{
		{"context", a.phaseContext},
		{"config", a.phaseConfig},
		{"validate", a.phaseValidate},
		{"logging", a.phaseLogging},
		{"enrich", a.phaseEnrich},
	}
}

// phaseContext sets up the cancelable root context and validates builtins.
func (a *App) phaseContext(cmd *cobra.Command) error {
	ctx, cancel := context.WithCancel(cmd.Context()) //nolint:gosec // cancel stored on a.cancel, called by signal handler
	a.cancel.Store(&cancel)
	cmd.SetContext(ctx)

	if err := a.startCPUProfile(); err != nil {
		return err
	}
	return a.validateBuiltins()
}

// phaseConfig fills the flags that were not given from their variables.
func (a *App) phaseConfig(cmd *cobra.Command) error {
	if isShellCompletion(cmd) {
		return nil // a bad variable must not break the Tab key
	}
	if err := checkGlobalFlags(cmd); err != nil {
		return err
	}
	if err := cliflags.ApplyEnv(cmd, refusedGlobalFlags(cmd)...); err != nil {
		return err //nolint:wrapcheck // names the variable.
	}
	if err := cliflags.CheckValues(cmd); err != nil {
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	}
	for _, warning := range cliflags.MisspelledEnv(os.Environ()) {
		fmt.Fprintln(cmd.ErrOrStderr(), warning)
	}
	if a.Flags.Quiet {
		a.Root.SetOut(io.Discard) // every command writes its result to cmd.OutOrStdout()
	}
	return nil
}

func isShellCompletion(cmd *cobra.Command) bool {
	return cmd.Name() == cobra.ShellCompRequestCmd || cmd.Name() == cobra.ShellCompNoDescRequestCmd
}

// phaseValidate rejects --sanitize on commands that don't implement it.
func (a *App) phaseValidate(cmd *cobra.Command) error {
	return a.checkSanitizeSupported(cmd)
}

// checkSanitizeSupported stops a command that would print real names. The
// variable covers every command, so one that reads no names just runs.
func (a *App) checkSanitizeSupported(cmd *cobra.Command) error {
	if !a.Flags.Sanitize || cmd.Annotations[cmdutil.AnnotationSanitizeAware] == "true" {
		return nil
	}
	source := cliflags.Source(cmd, cliflags.FlagSanitize)
	if source != "--"+cliflags.FlagSanitize {
		if cmd.Annotations[cmdutil.AnnotationNoNames] == "true" {
			return nil
		}
		return &ui.UserError{Err: fmt.Errorf("%s is set, but %q can't mask names; pass --sanitize=false to run it with the real ones", source, cmd.Name())}
	}
	return &ui.UserError{
		Err: fmt.Errorf("--sanitize is not supported by %q", cmd.Name()),
	}
}

// phaseLogging initializes the sanitizer and structured logger.
func (a *App) phaseLogging(_ *cobra.Command) error {
	ui.SetNoColor(a.Flags.NoColor)
	a.initSanitizer()
	if err := a.initLogger(); err != nil {
		return err
	}
	return nil
}

// phaseEnrich stores the logger in the Cobra context for command retrieval.
func (a *App) phaseEnrich(cmd *cobra.Command) error {
	ctx := cmdctx.WithLogger(cmd.Context(), a.Logger)
	cmd.SetContext(ctx)
	return nil
}

// releaseResources stops the CPU profile, writes the memory profile,
// and closes the log file. Called from the normal exit path
// (execute) and the error/signal path (cleanupBeforeExit). Each
// individual method has its own idempotency guard so calling both
// paths is safe.
func (a *App) releaseResources(cmd *cobra.Command) {
	a.stopCPUProfile()
	if cmd != nil {
		a.writeMemProfile(cmd)
	} else {
		a.writeMemProfileTo(os.Stderr)
	}
	a.closeLogCloser()
}

// closeLogCloser closes the bootstrap-attached LogCloser exactly
// once across postRun (normal exit) and cleanupBeforeExit (panic /
// signal / ctx-deadline finalizer). Reading a.LogCloser is guarded
// by bootstrapMu because phaseLogging assigns the field under the
// same mutex; the close + stderr warning are wrapped in
// logCloseOnce so a duplicate Close() call from the second path
// does not re-surface a stale failure as a second
// "Warning: close log file" line.
func (a *App) closeLogCloser() {
	a.logCloseOnce.Do(func() {
		a.bootstrapMu.Lock()
		closer := a.LogCloser
		a.bootstrapMu.Unlock()
		if closer == nil {
			return
		}
		if err := closer.Close(); err != nil {
			// LogCloser.Close failure means the log file's
			// final flush didn't reach disk. Surface via stderr
			// so an operator running with --log-file knows the
			// captured run may be truncated. Mirrors the
			// writeMemProfileTo fallback pattern.
			fmt.Fprintf(os.Stderr, "Warning: close log file: %v\n", err)
		}
	})
}

func (a *App) startCPUProfile() error {
	cpuPath, memPath := a.Flags.ProfilerConfig()
	if memPath != "" { // written at the end, when it is too late to stop the command
		opts := fsutil.DefaultWriteOpts()
		opts.Overwrite = true
		opts.AllowSymlink = a.Flags.AllowSymlinkOut
		f, err := fsutil.SafeCreateFile(memPath, opts)
		if err != nil {
			return contracts.NewFileError("create memory profile", memPath, err)
		}
		if err := f.Close(); err != nil {
			return contracts.NewFileError("create memory profile", memPath, err)
		}
	}
	if cpuPath == "" {
		return nil
	}
	opts := fsutil.DefaultWriteOpts()
	opts.Overwrite = true
	opts.AllowSymlink = a.Flags.AllowSymlinkOut
	f, err := fsutil.SafeCreateFile(cpuPath, opts)
	if err != nil {
		// Surface the activation failure to stderr in addition to
		// the returned error: the bootstrap path that calls us
		// returns the error and exits, but in test harnesses or
		// embedded use that swallow the error, the operator
		// should still see why profiling did not activate.
		fmt.Fprintf(os.Stderr,
			"Warning: --cpu-profile %q could not be opened (%v); profiling is not active\n", cpuPath, err)
		return contracts.NewFileError("create CPU profile", cpuPath, err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			slog.Debug("close cpu profile file after StartCPUProfile failure",
				"error", closeErr)
		}
		return fmt.Errorf("start CPU profile: %w", err)
	}
	a.cpuProfileFile.Store(f)
	return nil
}

func (a *App) stopCPUProfile() {
	// Atomic swap-to-nil is the load-and-take pattern: whichever
	// concurrent caller wins the swap closes the file; the other
	// gets nil and no-ops. Without this, two stop paths firing
	// near-simultaneously (panic recovery + post-run, or signal
	// handler + finalize) would both call f.Close() on the same
	// descriptor — undefined-behavior double-close.
	f := a.cpuProfileFile.Swap(nil)
	if f == nil {
		return
	}
	pprof.StopCPUProfile()
	if err := f.Close(); err != nil {
		// Mirror the memory-profile path: a CPU profile that fails
		// to flush is a diagnostic gap, not a fatal one. Log so the
		// silent-truncation case becomes visible without changing
		// the existing fire-and-forget contract. Fall back to
		// slog.Default when a.Logger is nil — same pattern as
		// recoverExecutePanic — so panic / signal paths still
		// surface the warning before the logger is wired.
		if a.Logger != nil {
			a.Logger.Warn("close CPU profile", "error", err)
		} else {
			slog.Default().Warn("close CPU profile", "error", err)
		}
	}
}

func (a *App) writeMemProfile(cmd *cobra.Command) {
	var stderr io.Writer
	if cmd != nil {
		stderr = cmd.ErrOrStderr()
	}
	a.writeMemProfileTo(stderr)
}

// writeMemProfileTo is the cmd-independent body of writeMemProfile.
// The error-path cleanup (cleanupBeforeExit) calls this directly so
// the profile is written even when the command failed before
// finalizeExecute ran. stderr may be nil; it is used only as the
// fallback when a.Logger is also nil.
func (a *App) writeMemProfileTo(stderr io.Writer) {
	_, memPath := a.Flags.ProfilerConfig()
	if memPath == "" {
		return
	}
	// Idempotency: a panic mid-run lands in both recoverExecutePanic
	// and the deferred finalize path; without the CAS guard the
	// second writer truncates the first writer's output.
	if !a.memProfileWritten.CompareAndSwap(false, true) {
		return
	}
	warnf := func(msg string, err error) {
		if a.Logger != nil {
			a.Logger.Warn(msg, "error", err)
			return
		}
		if stderr == nil {
			// Fall back to os.Stderr so a profile-write failure with
			// neither logger nor command-bound stderr still produces
			// a visible diagnostic. The previous shape silently
			// dropped warnings whenever both were nil — exactly the
			// scenario the cleanupBeforeExit path triggers when
			// bootstrap aborts before the logger has been attached.
			stderr = os.Stderr
		}
		fmt.Fprintf(stderr, "Warning: %s: %v\n", msg, err)
	}
	opts := fsutil.DefaultWriteOpts()
	opts.Overwrite = true
	opts.AllowSymlink = a.Flags.AllowSymlinkOut
	f, err := fsutil.SafeCreateFile(memPath, opts)
	if err != nil {
		warnf("create memory profile", err)
		return
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			warnf("close memory profile", closeErr)
		}
	}()
	runtime.GC()
	if writeErr := pprof.WriteHeapProfile(f); writeErr != nil {
		warnf("write memory profile", writeErr)
	}
}

// validateBuiltins checks integrity of embedded data (aliases, control IDs)
// at startup so errors flow through the normal exit-code path.
func (a *App) validateBuiltins() error {
	if err := predicates.ValidateAliases(); err != nil {
		return fmt.Errorf("built-in alias validation failed: %w", err)
	}
	if err := exposure.ValidateControlIDs(); err != nil {
		return fmt.Errorf("built-in control ID validation failed: %w", err)
	}
	return nil
}

// initLogger initializes the App logger based on flags.
func (a *App) initLogger() error {
	cfg := a.Flags.LoggingConfig()
	cfg.SanitizeWords = a.typedWords()
	lc, err := logging.NewLogger(cfg)
	if err != nil {
		return contracts.NewFileError("open log file", cfg.LogFile, err)
	}

	a.bootstrapMu.Lock()
	a.LogCloser = lc
	a.Logger = lc.Logger()
	a.bootstrapMu.Unlock()
	logging.SetDefaultLogger(lc.Logger())

	return nil
}
