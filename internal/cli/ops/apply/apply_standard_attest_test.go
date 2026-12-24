package apply_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
	"github.com/sufield/stave/pkg/stave"
)

// TestEvaluateStandard_RequireSignedNeedsKey: a library caller that asks
// for signed snapshots but gives no key must get an input error, not an
// evaluation of unverified data.
func TestEvaluateStandard_RequireSignedNeedsKey(t *testing.T) {
	_, err := applyops.EvaluateStandard(context.Background(), applyops.StandardRequest{
		ObservationsDir: t.TempDir(),
		RequireSigned:   true,
	})
	if !errors.Is(err, stave.ErrInvalidInput) || !strings.Contains(err.Error(), "RequireSigned") {
		t.Fatalf("EvaluateStandard error = %v, want the RequireSigned input error", err)
	}
}
