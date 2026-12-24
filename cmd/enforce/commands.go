package enforce

import (
	"github.com/spf13/cobra"
	"github.com/sufield/stave/cmd/enforce/baseline"
	"github.com/sufield/stave/cmd/enforce/gate"
)

// Factory functions for individual enforcement commands.

// NewGateCmd constructs the gatecmd component.
func NewGateCmd() *cobra.Command {
	return gate.NewCmd()
}

// NewBaselineCmd constructs the baselinecmd component.
func NewBaselineCmd() *cobra.Command { return baseline.NewCmd() }
