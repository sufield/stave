package stave_test

import (
	"context"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// NewControlRepository loads a --controls directory the same way the
// stave binary does; persona tools (stave-author) use it.
func TestNewControlRepository_LoadsControlsDir(t *testing.T) {
	ctls, err := stave.NewControlRepository().LoadControls(context.Background(), "../../internal/controls/s3")
	if err != nil {
		t.Fatalf("LoadControls: %v", err)
	}
	if len(ctls) == 0 {
		t.Fatal("no controls loaded from internal/controls/s3")
	}
}
