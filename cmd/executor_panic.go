package cmd

import (
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/platform/metadata"
)

func (a *App) recoverExecutePanic() {
	if recovered := recover(); recovered != nil {
		stack := debug.Stack()

		a.prepareSanitizer()
		panicMsg := panicMessageFromValue(recovered)
		sanitized := a.sanitizeExecuteMessage(panicMsg)

		// Match handleExecutionError: bootstrap failures can panic
		// before the structured logger is wired, so fall back to
		// slog.Default() rather than dropping the trace silently.
		// A panic that goes unlogged is the worst case for triage.
		logger := a.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("panic recovered",
			"panic", sanitized,
			"stack", string(stack),
		)

		// Stop signal delivery and unblock the signal-handler
		// goroutine before starting cleanup. This eliminates the race window
		// where a SIGINT could fire while we are cleaning up, which would
		// see a.cancel as nil and trigger a pre-bootstrap interrupt exit (130)
		// instead of the intended internal error exit (4).
		//
		// Atomic Swap so the deferred normal-path cleanup in Execute
		// observes nil here and skips calling the closure twice.
		if fn := a.cleanupInterrupt.Swap(nil); fn != nil {
			(*fn)()
		}

		// postRun is skipped on panic-recovery, so stop any active CPU
		// profile and flush the log file before exit. cleanupBeforeExit
		// captures both in one place handleExecutionError shares.
		a.cleanupBeforeExit()

		errInfo := a.buildPanicErrorInfo(sanitized)
		a.writeErrorInfo(errInfo)

		a.exit(ui.ExitInternal)
	}
}

func (a *App) buildPanicErrorInfo(sanitized string) *ui.ErrorInfo {
	userMsg := "internal error occurred; rerun with -vv to see details"
	if a.Flags.Verbosity >= 2 {
		userMsg = "internal error: " + sanitized
	}

	action := "Rerun with -vv and report the error at " + metadata.IssuesRef() + " if it persists."

	return ui.NewErrorInfo(ui.CodeInternalError, userMsg).
		WithTitle("Internal error").
		WithAction(action).
		WithURL(metadata.IssuesRef())
}

func panicMessageFromValue(recovered any) string {
	switch value := recovered.(type) {
	case error:
		return value.Error()
	case string:
		return value
	default:
		return fmt.Sprintf("(panic: %v, type %T)", recovered, recovered)
	}
}

// sanitizeExecuteMessage masks a message if the user asked for it. Without
// --sanitize it stays whole, so the user sees the path they typed.
func (a *App) sanitizeExecuteMessage(message string) string {
	if !a.Flags.Sanitize {
		return message
	}
	if a.sanitizer == nil {
		a.initSanitizer()
	}
	return a.sanitizer.ScrubMessage(message)
}
