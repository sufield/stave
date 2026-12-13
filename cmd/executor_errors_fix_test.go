package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/core/contracts"
)

func TestResolvePrimaryErrorSignal_FixableErrorShowsFixAndReason(t *testing.T) {
	err := contracts.NewFixableError(errors.New("vacuous proof: no hosts"), "Tag the hosts.", "nothing to check otherwise.")
	info := resolvePrimaryErrorSignal(err, err.Error(), "", "")
	if info.Code != ui.CodeInvalidInput {
		t.Fatalf("code = %s, want %s", info.Code, ui.CodeInvalidInput)
	}
	if !strings.Contains(info.Action, "Tag the hosts.") || !strings.Contains(info.Action, "Why: nothing to check otherwise.") {
		t.Fatalf("action must carry fix and reason: %q", info.Action)
	}
	if ExitCode(err) != ui.ExitInputError {
		t.Fatalf("exit = %d, want %d", ExitCode(err), ui.ExitInputError)
	}
}
