package apply

import (
	"context"
	"log/slog"

	"github.com/sufield/stave/internal/facade/validatecmd"
)

// ValidateContentContract runs the collector contract check against raw
// observation data (the --in single-file path). Returns rendered output
// and an exit-code sentinel.
func ValidateContentContract(ctx context.Context, data []byte, format string, fixHints bool) (ValidateProjectResult, error) {
	return validatecmd.ValidateContentContract(ctx, data, format, fixHints) //nolint:wrapcheck // engine wraps; preserve exit-code sentinels.
}

// ContractViolationCount loads observations from obsDir and returns the
// number of fields with the wrong type for the collector contract. Returns 0 on any error —
// callers use this for a non-blocking pre-flight warning.
func ContractViolationCount(ctx context.Context, obsDir string) int {
	n, err := validatecmd.ContractViolationCount(ctx, obsDir)
	if err != nil {
		slog.Debug("contract pre-flight skipped", "error", err)
		return 0
	}
	return n
}
