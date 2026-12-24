// Package cmdctx carries the configured logger through the command context.
package cmdctx

import (
	"context"
	"log/slog"

	"github.com/spf13/cobra"
)

type loggerKey struct{}

// WithLogger returns a context carrying the configured logger.
// Call this once during bootstrap; commands retrieve it via LoggerFromCmd.
func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey{}, logger)
}

// LoggerFromCmd retrieves the configured logger from the command's context.
// Falls back to slog.Default() if no logger was stored (e.g., in tests).
func LoggerFromCmd(cmd *cobra.Command) *slog.Logger {
	if cmd != nil {
		if l, ok := cmd.Context().Value(loggerKey{}).(*slog.Logger); ok && l != nil {
			return l
		}
	}
	return slog.Default()
}
